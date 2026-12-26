# NETWORK_FLOW quality investigation (5.0 Wave 3)

Lane: `NETWORK_FLOW` end-to-end producer and event boundary.
Worktree: `.tmp/network-flow-wt`, branch `feat/network-flow`.
Commits: `6eb3dd2` (capture/attribution hardening), `c8a1fa5` (quality evidence), plus the atomic follow-up commits on this branch (accounting/liveness/DNS, Windows IPv6, load benchmarks, report). Base before this lane: `8613137`.
Ownership: agent flow producer/capture/lifecycle/attribution, flow tests, and this lane document.
Not changed: Brain/detection, Frontend, Sensori non-flow, shared schema/API, `docs/benchmarks/5.0/flow-capture.md`, or the live stack `127.0.0.1:13000`.

Integration reference (read-only): branch `feat/integration-frontend-network-flow`, HEAD `c757a65 fix(frontend): keep unknown flow counters out of zero traffic`, merge `f2e5847` of `feat/frontend` (`731394f`) and `feat/network-flow` (`c8a1fa5`), matrix `docs/FRONTEND_READINESS_MATRIX.md`. The Frontend fix lives only on that branch; it is not part of `feat/network-flow`.

## 1. Gate verdict

Labels: `PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`. A `BLOCKED` gate has its real prerequisite listed; no synthetic benchmark or compile-only result is promoted to a live pass.

| Gate | Verdict | Evidence / prerequisite |
|---|---|---|
| G0 isolated worktree/branch and ownership | PASS | All work in `.tmp/network-flow-wt` on `feat/network-flow`; only `aegis-agent/internal/{flow,agent}` and this lane doc changed; no branch rewrites, merges, tags, deploy, or edits to Brain/Frontend/Sensori/shared docs/live stack. |
| G1 event contract and honest absences | PASS | `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` (includes NETWORK_FLOW linux/windows/netflow validates); `TestEventJSONHonestAbsences` proves counters/owner are omitted, not zeroed. |
| G2 semantics, lifecycle, DNS logic, concurrency | PASS | Host `go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/` PASS; `go vet` host and Linux PASS; DNS ambiguity test, LRU invariants, lifecycle tests. |
| G3 Linux live conntrack counters and close lifecycle | PASS (with prerequisites) | Isolated privileged container `nf-live-*`, hooks installed, `nf_conntrack_acct=1`: `TestLinuxConntrackLiveLoopback` PASS 8.72s (loopback 512 B + refresh; closed after FIN; counters bytes>512/packets>=4; no duplicate after destroy); `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.26s (closed before first dump: counters omitted, no `flow_bytes`/`flow_packets`). Prerequisites: root/CAP_NET_ADMIN, ctnetlink, active conntrack hook, `nf_conntrack_acct=1`. |
| G4 Linux default kernels with `nf_conntrack_acct=0` | PASS (honest absence) | Live isolated container with active hooks and `nf_conntrack_acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.50s; ctnetlink dump/events carry no counters; counters stay absent on wire and `flow_counters=unknown`; parser does not invent zero. Kernel sysctl is never changed by the agent. |
| G5 Linux source liveness and fallback | PASS | Unit + live: conntrack initial handshake/liveness monitor (`/proc/net/dev` vs ctnetlink records), explicit degraded status when hooks are absent or primary produces no events, bounded `/proc` fallback (5 s poll, `SourceOptions{DisableFallback:true}` test); `TestLinuxConntrackLivenessFallback` PASS 1.49s (subtests disabled 0.77s, active 0.47s); clean container `ProcNet` PASS 0.03s, `AFPacket` PASS 0.26s. |
| G6 Linux proc, AF_PACKET and DNS paths | PASS per component | Clean acct=0: `TestLinuxProcNetLiveLoopback` PASS 0.03s, `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s, `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.24s. Hooks+acct=1: proc 0.03s, AF_PACKET 2.31s, AF_PACKET DNS 3.30s, resolver-log-with-conntrack-primary PASS 0.80s. AF_PACKET fd close uses `sync.Once`, `EINTR`/`ENOBUFS` handled. |
| G7 Windows live TCP owner table (IPv4+IPv6) | PASS on this Windows host | `TestWindowsTCPTableSeesLiveConnection` PASS 3.00s (IPv4 loopback TCP; tuple, state, `OwnerPID > 0`, `OwnerProcess` non-empty); `TestWindowsTCP6TableSeesLiveConnection` PASS 2.00s (IPv6 loopback TCP owner table parsed and resolved). |
| G8 Windows remaining field parity (counters, UDP, ETW push) | BLOCKED (source limit) | Active Windows source is TCP owner table poll (`flow_sensor=proc`): IPv4+IPv6 TCP only; no counters, no UDP, no ETW tuple producer. Existing ETW code only enriches an existing tuple owner on `CONNECTION_ESTABLISHED`; do not describe it as an active tuple producer. Prerequisites for parity: owned ETW kernel-network tuple source + live Windows ETW test; UDP table/ETW producer + live test. |
| G9 Linux endpoint DNS | PASS (resolver log primary / AF_PACKET fallback) | Conntrack primary has no inline DNS; agent polls `/var/log/dnsmasq.log` while conntrack is active. Live isolated test `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s: dnsmasq query line -> `ObserveDNS` -> new outbound conntrack flow gets `dns_qname` and `direction=outbound`. AF_PACKET fallback inline UDP/53 live `TestLinuxAFPacketLiveDNSCorrelation` PASS (3.30s with acct=1, 0.24s clean). Concurrent pending queries for one client are all dropped and counted `flow_dns_ambiguous`; no FIFO guess. Limit: resolver log must be readable and dnsmasq must log queries; still correlation, never proof or process attribution. |
| G10 Linux router/OpenWrt transit and resolver log | BLOCKED runtime; PASS unit | Router profile (`transit` direction when both endpoints non-local, local-IP refresh, resolver-log polling independent of push source) compile-checked and unit-tested (`flow_quality_test.go`, `flow_test.go`, `go build` linux amd64/arm64/arm/mipsle). No router hardware/OpenWrt runtime. Prerequisite: real OpenWrt device with readable resolver log and real traffic. |
| G11 load, memory, eviction and conntrack cost | PASS synthetic caps; BLOCKED real traffic | Repeated `-cpu=1` benchmarks at cap 4096 and 10000 (table below): O(1) intrusive LRU eviction ~1.33 us at 4096, ~1.37 us at 10000; memory ~507/504 B/flow; conntrack parse 417 ns/msg, synthetic dump refresh 835 ns/entry. Real traffic/netlink dump CPU and memory budget NOT measured -> BLOCKED (needs production-like isolated traffic run; do not extrapolate). |
| G12 integrated agent -> Brain -> Frontend (G11 in Frontend matrix) | PASS on integration branch tree; incomplete after new lane changes | Integration branch `c757a65` (merge of `f2e5847`, producer `c8a1fa5`) on one Windows host: isolated Brain, compiled Windows agent, enrollment, real flows through UI, fields verified; matrix records 7/7 PASS. Scope: Windows `flow_sensor=proc` only, no counters, no Linux/router. Because this lane changed DNS/strategy semantics and heartbeat fields after `c8a1fa5`, the integrated run was NOT repeated on the new HEAD -> post-change integrated gate BLOCKED until an isolated merged-tree rerun; no payload/schema change, event shape stable. |

## 2. Reported symptoms: cause, evidence, disposition

| Symptom | Root cause found | Disposition |
|---|---|---|
| Missing flows / conntrack empty | Wrong ctnetlink IDs, root tuple offsets, nested flag masking. | Fixed in `flow/conntrack.go` against kernel UAPI and real bytes in privileged netns. |
| Flows with 0/0 or wrong counters | Wrong attribute IDs 6/7 vs 9/10, host byte order, only one leg. Events never carry counters; dumps only with `nf_conntrack_acct=1`. | Fixed IDs/endianness/nesting, sum orig+reply, 5 s refresh, zero counters omitted; default acct=0 remains genuinely unknown. |
| Short/lingering flows closed early or duplicated | Missing TCP protoinfo state, wrong `IPS_CONFIRMED` bit, single FIN closed AF_PACKET, destroy re-emitted, TIME_WAIT rows. | Fixed parser/lifecycle; short flow before refresh tested to omit counters. |
| Loopback/probing direction | Loopback is real and appears twice on `lo`; old AF_PACKET assigned received only; direction guessed. | All-interface AF_PACKET, loopback outgoing copy skipped; loopback/ambiguous -> `unknown`; only router profile -> `transit`. |
| `unknown process` | Windows only exposed PID; Linux has no owner. | Windows resolves executable basename per unique PID per poll, IPv4+IPv6; owner omitted on failure/exit race; Linux owner absent. |
| Missing/incorrect DNS | Resolver log only polled with no push source; no caps/gating. | Linux resolver log polled every 5 s with push active; strict client key, 120 s window, cap 4096, 50 qnames/s ceiling, sampled/orphan counters; multiple pending queries for one client are ambiguous and dropped (`DNSAmbiguous`), not FIFO-guessed. |
| Timestamps looked like creation time | First-seen timestamp reused with stable FlowID. | `timestamp` is close/expire/emit time; FlowID stable over tuple; consumers key on `(agent_id, flow_id, timestamp, flow_state)`. |

## 3. Platform x field matrix

Labels: PASS-live = real OS/kernel in this lane; PASS-unit = deterministic unit test; N/A-absent = source cannot supply and field is omitted, never zero; BLOCKED = unverified path.

| Platform / source | 5-tuple + proto | Direction | State / close | Bytes + packets | PID / owner_process | DNS qname | Prerequisites | Tests | Limits |
|---|---|---|---|---|---|---|---|---|---|
| Linux conntrack netlink | IPv4+IPv6 TCP/UDP/ICMP; PASS-live | Local-IP classification; loopback `unknown`; PASS-live | NEW/ESTABLISHED; TIME_WAIT/CLOSE/delete closed; PASS-live | Orig+reply from dump; absent if `acct=0` or before first refresh; PASS-live acct=1 and acct=0 | N/A-absent | N/A inline; resolver log on Linux | root/CAP_NET_ADMIN, ctnetlink, conntrack hook, `acct=1` for counters | unit fixtures + privileged container PASS 8.72s / short-flow 0.26s / no-acct 0.50s | Events omit counters; short flows before dump lack counters; hooks absent -> degraded/liveness fallback; real traffic cost unmeasured |
| Linux AF_PACKET fallback | IPv4 TCP/UDP/ICMP (EtherType 0x0800; no IPv6/VLAN); PASS-live | Local-IP set; loopback unknown; external outbound; PASS-live | SYN/new, SYN+ACK/established, FIN both ways, RST immediate; PASS-unit+live | Per-packet deltas, both directions summed (IP bytes); PASS-live | N/A-absent | Inline UDP/53 question parser; PASS-live correlation | root/CAP_NET_RAW; binds all interfaces | live container PASS all-interfaces + DNS | No BPF filter (all packets to userspace -> CPU risk); not started when conntrack primary starts |
| Linux proc / nf_conntrack fallback | `/proc/net/nf_conntrack` else `/proc/net/{tcp,tcp6,udp,udp6}`; PASS-live | Listener-port orientation; both loopback unknown; PASS-live | ESTABLISHED/NEW; dead/LISTEN skip; close after 2 missing 5 s snapshots; PASS-live | nf_conntrack only both legs; `/proc/net/tcp*` produces absent counters | N/A-absent | N/A | readable proc files | live container PASS 0.03s | 5 s poll misses short flows; no owner/counters on proc files |
| Linux router profile (OpenWrt) | Same sources + transit classification | `transit` only both endpoints non-local; PASS-unit | Same sources | Same sources | N/A-absent | dnsmasq query log `/var/log/dnsmasq.log` parsed and polled with push active; PASS-unit | readable resolver log | compile/vet/unit only | BLOCKED: no real router/OpenWrt; resolver rotation fix `37b33e8` not in base; no answer-IP correlation |
| Windows TCP owner table (`flow_sensor=proc`) | IPv4+IPv6 TCP only; listener-port orientation; PASS-live IPv4 loopback (3.00s) and IPv6 loopback (2.00s) | Loopback unknown; listener inbound else outbound; PASS-unit+live | SYN new; ESTABLISHED/closing; dead/LISTEN/TIME_WAIT/CLOSED/DELETE_TCB skipped; snapshot disappearance closes after 2 polls; PASS-unit+live | N/A-absent | PID + executable basename resolved in poll; PASS-live non-empty both | N/A-absent | normal user; no ETW elevation needed | unit + Windows host live IPv4/IPv6 PASS | TCP only; no counters/UDP; short flows between 5 s polls missed; exit race can omit owner process |
| Windows ETW kernel-network | design only | — | — | — | enrichment of existing tuple by remote host:port on CONNECTION_ESTABLISHED | — | elevated ETW helper | BLOCKED: no tuple producer integration/live test | `flow-capture.md` claims ETW primary + counters; not true for current agent |
| Other OS (`source_other.go`) | no source (declared) | — | — | — | — | — | — | compile only; degraded unsupported_platform | Not covered. |

Provenance/confidence:
- 5-tuple/proto: high (kernel source or packet header).
- Counters: high when present (conntrack dump acct=1 or AF_PACKET); unknown when absent (acct=0, pre-refresh close, proc files, Windows owner table). Never turn absent into 0.
- Owner: Windows PID high, name high for live process / unknown after exit race; Linux always unknown.
- DNS: heuristic correlation (client IP + single pending query within 120 s, no resolver answer IP); confidence medium; never proof of which domain a connection used, and qname attaches only on new outbound non-DNS flow creation. Concurrent queries are dropped, not guessed.
- State: TCP conntrack/time-wait/delete and AF_PACKET FIN/RST observed; UDP/ICMP presence/timeout; Windows snapshot presence-based.
- Direction: high for non-loopback non-local vs local; `unknown` for loopback/ambiguous/missing local set; `transit` only router profile both endpoints non-local.

## 4. Semantics at the event boundary

- `flow_bytes`/`flow_packets`: sum of both directions observed by the source; present only if > 0; absent (not 0) when the source cannot observe them. AF_PACKET counts IP length (header + payload), not Ethernet framing.
- `direction`: `inbound` / `outbound` / `transit` (router profile only) / `unknown`. Loopback and non-classifiable flows are `unknown`; contract has no `local`.
- `flow_state`: `new`, `established`, `closed`, `expired`; TCP FIN closes AF_PACKET only after both directions saw FIN; conntrack closes at TIME_WAIT/CLOSE/delete. Eviction emits `expired` with `flow_truncated=true`.
- `timestamp`: close/expire/emit observation time. `flow_id`: stable hash of start 5-tuple; periodic updates (every 300 s, or +1 MiB / +100k packets) and final close reuse it with a newer timestamp.
- `flow_sensor`: `conntrack` / `af_packet` / `proc` / `etw` / `unknown`; degradation visible per event and heartbeat.
- Sampling: `sampling: "sampled:1-in-N"` on admitted flows while sampler active; heartbeat adds `flow_sample_factor`, `flow_sampled`, `flow_bad_record`, `flow_dns_orphan`, `flow_dns_sampled`, `flow_dns_correlated`, `flow_dns_ambiguous`, `flow_source_health`, `flow_source_reason`, `flow_source_fallback`, `flow_counters`, `flow_dropped`. Source health: `ok` or `degraded`; reason examples `conntrack_no_events_with_traffic`, `conntrack_recv_error`, `push_sources_unavailable`, `unsupported_platform`; fallback `proc`; counters `conntrack_dump_refresh`, `unavailable_acct_off`, `packet_capture`, `unavailable`, `unknown`.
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
go test -count=1 -v -run TestWindowsTCPTableSeesLiveConnection ./internal/flow/
# PASS 3.00s (Windows host, loopback TCP IPv4; OwnerPID > 0, OwnerProcess non-empty)
go test -count=1 -v -run TestWindowsTCP6TableSeesLiveConnection ./internal/flow/
# PASS 2.00s (Windows host, loopback TCP IPv6; parsed owner table and resolved owner)
```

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

Evidence files (lane-created): `.tmp/nf-live-20261226/{clean,noacct_hooks,acct_hooks,repeat,memory,primary_dns,bench_flow_final}.out/.txt` (note: `memory.txt` holds memory/sampling output; `.out` files are final runs; benchmark output `bench_flow_final.txt`).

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
- Conntrack parse and dump-refresh benchmarks are synthetic parser/table updates, not measured netlink/real-traffic cost. Real-traffic dump CPU cost remains BLOCKED.
- Deployment caps: single-host endpoint default 4096; server sensor profile 10000; router profile 2048 (router runtime BLOCKED).

## 6. Limits, blocked gates and prerequisites

1. Accounting: counters require `nf_conntrack_acct=1`; default kernels have 0. The agent detects `/proc/sys/net/netfilter/nf_conntrack_acct`, exposes `flow_counters=unknown` when unavailable, and never invents zero. Events never carry counters; only the 5 s dump fills them, so flows closing before refresh legitimately have no counters (tested). Operational requirement: enable accounting explicitly on the host if byte/packet fields are required; do not enable automatically.
2. Liveness: ctnetlink bind succeeds without hooks; liveness monitor marks degraded and can fall back to bounded `/proc` poll (5 s, optional `DisableFallback`). Fallback never starts AF_PACKET or changes privileges automatically.
3. DNS: conntrack primary has no inline DNS; uses readable `/var/log/dnsmasq.log` (live tested in isolated container). AF_PACKET fallback parses inline UDP/53. Windows has no DNS source. Concurrent queries for one client are dropped/counted, never misattributed. Resolver log rotation hardening (`37b33e8`) is on `feat/sensors` and not in this base: handoff to owner.
4. Windows: TCP IPv4+IPv6 owner table live tested; no counters, no UDP, no ETW tuple producer. Do not declare ETW live; only existing tuple owner enrichment. Remaining parity is BLOCKED until an owned ETW/UDP source and live tests exist.
5. AF_PACKET fallback: no BPF filter, IPv4 only, all packets to userspace; not started when conntrack primary starts. Avoid on high-throughput links without a filter.
6. Owner lookup race: Windows process exit between table read and query leaves PID present and `owner_process` omitted; Linux sources never provide owner.
7. Router/OpenWrt: runtime BLOCKED (no real device). Unit/compile coverage only: transit direction classification, resolver log parser/polling, no device traffic; resolver log rotation and firewall integration unverified.
8. Real-traffic load and conntrack dump cost: BLOCKED; requires isolated production-like traffic run.
9. Integrated E2E after new lane changes: BLOCKED (not rerun); prior G11 PASS is on integration tree `c757a65`/`f2e5847` with producer `c8a1fa5`, Windows host only, `flow_sensor=proc` without counters; rerun on merged tree with new HEAD required before claiming new integrated PASS. Frontend fix `isZeroTraffic`/port unknown is on integration branch only.
10. GA: `NETWORK_FLOW` is NOT declared GA. Remaining capability/platform gates: Windows ETW/UDP/counters, real OpenWrt, real-traffic cost, post-change integrated rerun.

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

Handoff items (not edited here; require other ownership):
- **Frontend `isZeroTraffic`**: resolved on `feat/integration-frontend-network-flow` `c757a65` (missing counters shown as unknown, not zero traffic; port unknown filter fixed). Not present on `feat/network-flow`; integration owner keeps parity. Brain does not persist/expose `provenance`/`sampling` -> Brain owner.
- **Timestamp/FlowID semantics**: consumers key/dedupe on `(agent_id, flow_id, timestamp, flow_state)`, not `flow_id` alone; order by `timestamp`.
- **Loopback/direction**: `direction=unknown` on loopback is intentional; do not coerce to outbound/inbound.
- **Owner absence**: only Windows proc supplies `pid`/`owner_process`; keep missing owner unknown/blank, never fabricated.
- **Counters**: absent means unmeasured; do not chart as zero. Bidirectional-sum semantics (orig+reply) intentional.
- **DNS confidence**: display `dns_qname` as correlated hint; avoid enforcement attribution on concurrent queries.
- **Shared docs ownership**: `docs/benchmarks/5.0/flow-capture.md` still describes Windows ETW primary/counters, AF_PACKET BPF, and answer-IP DNS; owner must align it with actual producer. Resolver rotation fix `37b33e8` (`feat/sensors`) must be reconciled with `agent/flow_linux.go` polling (handoff to Sensori/agent flow owner; do not edit in this lane).
- **Integration rerun**: after this lane's semantics changes (DNS ambiguity, liveness/accounting status, Windows IPv6), rerun isolated agent->Brain->Frontend on the merged tree before declaring the new HEAD integrated PASS.

## 8. Files changed in this lane

- `aegis-agent/internal/flow/conntrack.go`: corrected ctnetlink parser (IDs, nesting flags, status bits, protoinfo TCP state, IPv6, orig+reply counters, delete/dump closeOnly).
- `aegis-agent/internal/flow/flow.go`: direction, FIN both-way/RST/suppression, DNS gating/caps/ambiguity/sampling, sampling metadata, periodic/timestamp semantics, closeOnly, stats/source status, intrusive O(1) LRU eviction, both-leg enrichment, ICMP mapping.
- `aegis-agent/internal/flow/localips.go` (new): local IP discovery/canonicalization/direction helpers.
- `aegis-agent/internal/flow/packet.go`: SYN/FIN/RST flags.
- `aegis-agent/internal/flow/proc.go`, `proc_source.go`: nf_conntrack both legs/state skip, IPv4+IPv6 `/proc/net` parsing, dead-state skip, listener orientation.
- `aegis-agent/internal/flow/source_linux.go`: conntrack binding/groups/buffer/refresh dump, handshake/liveness monitor, `/proc` bounded fallback with options, accounting detection/status, AF_PACKET all interfaces, loopback outgoing skip, buffer, `sync.Once` fd close, `EINTR`/`ENOBUFS` handling; source order.
- `aegis-agent/internal/flow/source_other.go`: `StartSourcesWithOptions` degraded status on unsupported platform.
- `aegis-agent/internal/flow/source_windows.go`, `tcptable.go`: IPv4+IPv6 TCP owner table parsing, orientation/state skip, Windows PID->basename resolution.
- `aegis-agent/internal/agent/agent.go`: heartbeat fields for DNS correlation/ambiguity, source health/reason/fallback and counters; existing profile queue/local-IP/transit/resolver polling wiring.
- Tests: `flow_test.go`, `flow_quality_test.go`, `flow_load_test.go`, `source_linux_test.go`, `source_windows_test.go`, `internal/agent/flow_linux_test.go` (new primary DNS live test).
- This lane document only; no shared docs, Brain, Frontend, schema, or non-flow sensor edits.
