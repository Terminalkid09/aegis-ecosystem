# NETWORK_FLOW quality investigation (5.0 Wave 3)

Lane: `NETWORK_FLOW` end-to-end producer and event boundary.
Worktree: `.tmp/network-flow-wt`, branch `feat/network-flow`.
Commits: `6eb3dd2` (capture/attribution hardening), `c8a1fa5` (quality evidence), `12311bd` (Windows UDP probe and live poll benchmark), `f6f0bd8` (ETW network data mapper), `bf7fd18` (ETW stream consumer), `b15b432` (Linux live cost probe), plus the atomic follow-up commits on this branch (accounting/liveness/DNS, Windows IPv6, load benchmarks, report, Windows UDP limits, ETW schema/handoff). Base before this lane: `8613137`.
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
| G5 Linux source liveness and fallback | PASS | Unit + live: conntrack initial handshake/liveness monitor (`/proc/net/dev` vs ctnetlink records), explicit degraded status when hooks are absent or primary produces no events, bounded `/proc` fallback (5 s poll, `SourceOptions{DisableFallback:true}` test); `TestLinuxConntrackLivenessFallback` PASS 1.49s (subtests disabled 0.77s, active 0.47s); clean container `ProcNet` PASS 0.03s, `AFPacket` PASS 0.26s. On the cost-probe HEAD rerun in a fresh no-hooks namespace: PASS 1.52s (disabled 0.77s, active 0.47s), degraded reason/fallback asserted; hooks namespace runs assert `SourceHealth=ok` and the exact `Counters` mode (`conntrack_dump_refresh` at acct=1, `unavailable_acct_off` at acct=0). |
| G6 Linux proc, AF_PACKET and DNS paths | PASS per component | Clean acct=0: `TestLinuxProcNetLiveLoopback` PASS 0.03s, `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s, `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.24s. Hooks+acct=1: proc 0.03s, AF_PACKET 2.31s, AF_PACKET DNS 3.30s, resolver-log-with-conntrack-primary PASS 0.80s. AF_PACKET fd close uses `sync.Once`, `EINTR`/`ENOBUFS` handled. |
| G7 Windows live TCP owner table (IPv4+IPv6) | PASS on this Windows host | `TestWindowsTCPTableSeesLiveConnection` PASS 3.00s (IPv4 loopback TCP; tuple, state, `OwnerPID > 0`, `OwnerProcess` non-empty); `TestWindowsTCP6TableSeesLiveConnection` PASS 2.00s (IPv6 loopback TCP owner table parsed and resolved). |
| G8a Windows UDP IPv4 | BLOCKED (live source); non-privileged parser PASS-unit | Active Windows source is TCP owner table poll (`flow_sensor=proc`). `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) exposes only local bound endpoints (local addr, local port, PID), with no remote address, state or counters, so it cannot form a UDP 5-tuple. Live probe `TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv4` PASS 0.01s (connected UDP socket present as local endpoint; partial record without remote rejected by `Valid()`); producer emits no UDP. TDH schema confirms Kernel-Network UDPv4 send/receive events 42/43 carry PID, size, saddr/daddr, sport/dport, seqnum, connid; pure mapper `ParseETWNetworkDataLine`/`MapETWNetworkData` covers both and is unit-tested, but it is not started: the current session is not elevated and the helper does not emit `NETWORK_DATA`. Prerequisite: elevated Windows test host, extended owned helper/session, agent wiring and live UDP test. |
| G8b Windows UDP IPv6 | BLOCKED (live source); non-privileged parser PASS-unit | Same API limit for IPv6 (`MIB_UDP6ROW_OWNER_PID` 28-byte rows: local addr, scope, local port, PID; no remote). Live probe `TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv6` PASS 0.00s on this host (IPv6 loopback available). TDH schema shows events 58/59 have 16-byte binary `saddr`/`daddr`, `sport`/`dport` uint16, PID, size, seqnum, connid; pure mapping covers both and is unit-tested, not active. Prerequisite: elevated Windows test host, extended owned helper/session, agent wiring and live IPv6 UDP test. |
| G8c Windows owner attribution | PASS live for TCP IPv4+IPv6; BLOCKED for UDP flow owner | TCP owner table: `OwnerPID > 0` and resolved executable basename live on IPv4 (3.01s) and IPv6 (2.00s) loopback; PID is resolved per unique PID per poll, process exit race leaves PID with blank `owner_process`. UDP owner table identifies only the process that bound the local UDP socket (`dwOwningPid`), not the owner of a remote UDP flow (no remote tuple); so no UDP flow owner is claimed. ETW network data events carry `PID` only (no process name); mapper copies PID and leaves `owner_process` empty (unit-test only, not live). |
| G8d Windows counters | BLOCKED (source limit; ETW counters unverified) | TCP owner table rows carry no byte/packet counters; live IPv6 test asserts counters stay absent/zero in record and omitted on wire. TCP extended statistics (`GetPerTcpConnectionEStats`/`GetPerTcp6ConnectionEStats`) are disabled by default, must be enabled per connection with `SetPerTcpConnectionEStats`/`SetPerTcp6ConnectionEStats` by an Administrator (mutates connection state), and are TCP-only; no UDP per-flow counters API. Kernel-Network data events do expose a documented `size` (uint32) field, but it is decoded and deliberately not mapped to `flow_bytes`/`flow_packets` until live validation covers retransmit, offload, loopback duplication and event volume; mapper unit tests assert counters stay absent. Not derived from TCP state and never invented; counters remain unknown/absent. |
| G8e Windows ETW tuple producer | BLOCKED live; schema + mapper + stream consumer PASS-unit | Ownership audit: `aegis-ebpf/` and `aegis-agent/internal/guard/etw/` belong to WS-S; `internal/agent`/transport belongs to WS-G; WS-R/this lane owns `internal/flow/**` and this lane doc. Neither the helper nor guard/transport was changed. Existing `aegis-etw.exe` consumes `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-Network` event ID 12 (IPv4 TCP connect attempt, remote ip:port + PID only); agent only calls `EnrichByDst` on `CONNECTION_ESTABLISHED` to enrich owner of an existing flow tuple. It has no local tuple, IPv6, UDP or counters and must not be called a tuple producer. TDH metadata read locally (no elevation, no trace session) confirms Kernel-Network data events: 10/11 TCPv4 send/recv, 26/27 TCPv6 send/recv, 42/43 UDPv4 send/recv, 58/59 UDPv6 send/recv; fields `PID` uint32, `size` uint32, `daddr`/`saddr` uint32 (IPv4) or 16-byte binary (IPv6), `dport`/`sport` uint16, `seqnum` uint32, `connid` uint32 (10/26 also `startime`/`endtime` uint32). Events 13/15/28/31/29/32 (close/established/reconnect) exist but are not mapped without live proof. Flow-owned code in `aegis-agent/internal/flow/etw.go` (`ParseETWNetworkDataLine`, `MapETWNetworkData`, `ConsumeETWNetworkDataStream`) maps the 8 data events to 4-tuple+proto, send=outbound/recv=inbound direction (loopback unknown), PID and `flow_sensor=etw`; the stream consumer skips/counts malformed lines, merges send+recv into one flow, propagates pipe errors and expires short flows on protocol timeout without invented close/owner/counters. Unit tests cover all IDs, loopback, 21 invalid cases, malformed lines, EOF/pipe error and short socket. It is not connected to the helper/guard/agent transport and is not started. Live ETW requires an Administrator token and a helper extension/session decision; current session is not elevated (`IsInRole(Administrator)` = False), so no live proof: prerequisite elevated Windows test host, WS-S/WS-G wiring and live test. |
| G9 Linux endpoint DNS | PASS (resolver log primary / AF_PACKET fallback) | Conntrack primary has no inline DNS; agent polls `/var/log/dnsmasq.log` while conntrack is active. Live isolated test `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s: dnsmasq query line -> `ObserveDNS` -> new outbound conntrack flow gets `dns_qname` and `direction=outbound`. AF_PACKET fallback inline UDP/53 live `TestLinuxAFPacketLiveDNSCorrelation` PASS (3.30s with acct=1, 0.24s clean). Concurrent pending queries for one client are all dropped and counted `flow_dns_ambiguous`; no FIFO guess. Limit: resolver log must be readable and dnsmasq must log queries; still correlation, never proof or process attribution. |
| G10 Linux router/OpenWrt transit and resolver log | BLOCKED runtime; PASS unit | Router profile (`transit` direction when both endpoints non-local, local-IP refresh, resolver-log polling independent of push source) compile-checked and unit-tested (`flow_quality_test.go`, `flow_test.go`, `go build` linux amd64/arm64/arm/mipsle). No router hardware/OpenWrt runtime. Prerequisite: real OpenWrt device with readable resolver log and real traffic. |
| G11 load, memory, eviction and conntrack cost | PASS live controlled low-load (Linux) + synthetic; PASS live Windows poll sample; BLOCKED production/high-rate/ETW | Controlled low-load Linux probe (`TestLinuxFlowCostProbe`, 3 disposable containers with fresh netns; see section 5): proc poll avg 1.795 ms/poll; AF_PACKET 120 packets/8 flows in 5.77 ms CPU (missed 0); conntrack one production 5 s refresh with 32 held flows costs 5.79-6.61 ms CPU in the idle refresh window (~0.11-0.12% of one core), 12-flow short-burst event/close ~0.05-0.35 ms latency, 32 closes ~0.05-0.13 ms; acct=1 counters present after dump, acct=0 absent/omitted, health ok/degraded verified. Bounded traffic only, shared WSL2 host with other lane containers active -> high-rate/saturation/production-like load is BLOCKED and was not launched. Repeated `-cpu=1` synthetic benchmarks at caps 4096/10000: O(1) LRU ~1.33/1.37 us, memory ~507/504 B/flow, conntrack parse 417 ns/msg, synthetic dump refresh 835 ns/entry. Windows real-API poll sample (`BenchmarkWindowsFetchTCPTableRecords`, 8 held loopback connections, 20 iterations): 1.88 ms/op, 110,255 B/op, 553 allocs/op, 102 records/op; TCP owner-table poll only, not ETW producer cost. ETW producer CPU/memory/event-rate cost remains unmeasured -> BLOCKED. |
| G12 integrated agent -> Brain -> Frontend (G11 in Frontend matrix) | PASS on integration branch tree; BLOCKED for new HEAD until next integration phase | Integration branch `c757a65` (merge of `f2e5847`, producer `c8a1fa5`) on one Windows host: isolated Brain, compiled Windows agent, enrollment, real flows through UI, fields verified; matrix records 7/7 PASS. Scope: Windows `flow_sensor=proc` only, no counters, no Linux/router. Because this lane changed DNS/strategy semantics, heartbeat fields and Windows UDP/owner/counter evidence after `c8a1fa5`, the integrated run was NOT repeated on the new HEAD: the end-to-end agent -> Brain -> Frontend rerun is deferred to the next integration phase, after feature branches reach stable checkpoints. Future rerun test list now also includes: if WS-S/WS-G wire the ETW producer, assert one `NETWORK_FLOW` event per tuple with `flow_sensor=etw`, PID, direction, absent counters/owner name and idle `expired` state (no fabricated close) for Windows TCP/UDP IPv4/IPv6; without that wiring, E2E remains `flow_sensor=proc` TCP only. Gate remains BLOCKED for the new HEAD; no payload/schema change, event shape stable. |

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
| Windows UDP missing and ETW called a producer | UDP owner table has local endpoints only; helper consumes only Kernel-Network ID 12 (remote + PID). | Added pure, non-privileged mapping for Kernel-Network data events 10/11/26/27/42/43/58/59 (4-tuple, direction, PID); UDP and counters remain absent/unknown on the active producer; technical handoff records schema, prerequisites and gates. |

## 3. Platform x field matrix

Labels: PASS-live = real OS/kernel in this lane; PASS-unit = deterministic unit test; N/A-absent = source cannot supply and field is omitted, never zero; BLOCKED = unverified path.

| Platform / source | 5-tuple + proto | Direction | State / close | Bytes + packets | PID / owner_process | DNS qname | Prerequisites | Tests | Limits |
|---|---|---|---|---|---|---|---|---|---|
| Linux conntrack netlink | IPv4+IPv6 TCP/UDP/ICMP; PASS-live | Local-IP classification; loopback `unknown`; PASS-live | NEW/ESTABLISHED; TIME_WAIT/CLOSE/delete closed; PASS-live | Orig+reply from dump; absent if `acct=0` or before first refresh; PASS-live acct=1 and acct=0 | N/A-absent | N/A inline; resolver log on Linux | root/CAP_NET_ADMIN, ctnetlink, conntrack hook, `acct=1` for counters | unit fixtures + privileged container PASS 8.72s / short-flow 0.26s / no-acct 0.50s; low-load cost probe PASS acct=0/1 (section 5) | Events omit counters; short flows before dump lack counters; hooks absent -> degraded/liveness fallback; controlled low-load real cost measured; high-rate/production cost unmeasured (BLOCKED) |
| Linux AF_PACKET fallback | IPv4 TCP/UDP/ICMP (EtherType 0x0800; no IPv6/VLAN); PASS-live | Local-IP set; loopback unknown; external outbound; PASS-live | SYN/new, SYN+ACK/established, FIN both ways, RST immediate; PASS-unit+live | Per-packet deltas, both directions summed (IP bytes); PASS-live | N/A-absent | Inline UDP/53 question parser; PASS-live correlation | root/CAP_NET_RAW; binds all interfaces | live container PASS all-interfaces + DNS; low-load cost probe 120 packets/8 flows, 5.77 ms CPU, 0 missed (section 5) | No BPF filter (all packets to userspace -> CPU risk); not started when conntrack primary starts; only bounded low-load cost measured |
| Linux proc / nf_conntrack fallback | `/proc/net/nf_conntrack` else `/proc/net/{tcp,tcp6,udp,udp6}`; PASS-live | Listener-port orientation; both loopback unknown; PASS-live | ESTABLISHED/NEW; dead/LISTEN skip; close after 2 missing 5 s snapshots; PASS-live | nf_conntrack only both legs; `/proc/net/tcp*` produces absent counters | N/A-absent | N/A | readable proc files | live container PASS 0.03s; low-load cost probe 8 flows avg 1.795 ms/poll (section 5) | 5 s poll misses short flows; no owner/counters on proc files; only bounded low-load cost measured |
| Linux router profile (OpenWrt) | Same sources + transit classification | `transit` only both endpoints non-local; PASS-unit | Same sources | Same sources | N/A-absent | dnsmasq query log `/var/log/dnsmasq.log` parsed and polled with push active; PASS-unit | readable resolver log | compile/vet/unit only | BLOCKED: no real router/OpenWrt; resolver rotation fix `37b33e8` not in base; no answer-IP correlation |
| Windows TCP owner table (`flow_sensor=proc`) | IPv4+IPv6 TCP only; listener-port orientation; PASS-live IPv4 loopback (3.01s) and IPv6 loopback (2.00s) | Loopback unknown; listener inbound else outbound; PASS-unit+live | SYN new; ESTABLISHED/closing; dead/LISTEN/TIME_WAIT/CLOSED/DELETE_TCB skipped; snapshot disappearance closes after 2 polls; PASS-unit+live | N/A-absent; no counters in table; EStats admin-gated and not enabled; PASS-live absence assertion | PID + executable basename resolved in poll; PASS-live non-empty both IPv4/IPv6; exit race can omit process name | N/A-absent | normal user; no ETW elevation needed | unit + Windows host live IPv4/IPv6 PASS; live poll benchmark 1.88 ms/op, 102 records/op, 110 KB/op, 553 allocs/op | TCP only; no counters/UDP; short flows between 5 s polls missed; exit race can omit owner process; real-traffic budget unmeasured; poll benchmark is not ETW producer cost |
| Windows UDP owner table (investigated, not a flow source) | IPv4+IPv6 local bound endpoints only (addr, port, PID); no remote tuple; live probe PASS 0.01s | Not derivable without remote; never invented | N/A: connectionless; not invented | N/A-absent | local bound socket PID only, not flow owner; PASS-live probe | N/A | normal user read for local table; remote tuple needs ETW/packet capture | live probe IPv4+IPv6 PASS; producer emits no UDP | BLOCKED IPv4 and IPv6 UDP flows: pure ETW mapper for 42/43 and 58/59 PASS-unit but inactive; needs elevated helper/session + live test |
| Windows ETW network data events (schema + mapper + flow stream consumer, not wired, not started) | IPv4+IPv6 TCP+UDP 4-tuple+proto from Kernel-Network IDs 10/11/26/27/42/43/58/59; TDH schema verified; PASS-unit parser and `ConsumeETWNetworkDataStream` (inactive) | send=outbound, recv=inbound; loopback unknown; PASS-unit | not mapped: close/established events 13/15/28/31/29/32 exist but unverified; data stream expiry uses protocol idle timeout, no close invented; PASS-unit | N/A-absent: `size` uint32 is per-event reported size, not proven flow total; not mapped/aggregated; PASS-unit absence | PID from event mapped PASS-unit; no process name (`owner_process` absent) | N/A | Administrator token for Kernel-Network trace session; WS-S helper extension emitting `NETWORK_DATA` JSONL; WS-G/guard transport wiring; live elevated host | unit tests all 8 IDs, loopback, 21 invalid cases, malformed stream lines, EOF/pipe error, short-socket timeout, merge/expiry/no counters; no live ETW run | BLOCKED live: current session not elevated; helper/guard/transport owned by WS-S/WS-G and not modified; helper extension and session architecture not chosen; cost unmeasured; no UDP/counter claim on active producer |
| Windows ETW (existing helper, enrichment only) | No tuple producer: Kernel-Network ID 12 gives remote ip:port + PID only (IPv4 TCP connect attempt); no local endpoint, IPv6, UDP or counters; events 15/31 established exist but helper does not emit them | not supplied; agent enriches existing tuple owner by remote host:port on CONNECTION_ESTABLISHED | not supplied | not supplied | PID/name from helper on existing tuple; PASS-unit | N/A | Administrator kernel trace session; current session not elevated | unit only; no live ETW run | BLOCKED as producer; `flow-capture.md` ETW primary/counters claim not true |
| Other OS (`source_other.go`) | no source (declared) | — | — | — | — | — | — | compile only; degraded unsupported_platform | Not covered. |

Provenance/confidence:
- 5-tuple/proto: high (kernel source or packet header).
- Counters: high when present (conntrack dump acct=1 or AF_PACKET); unknown when absent (acct=0, pre-refresh close, proc files, Windows TCP/UDP owner tables). Windows TCP EStats are administrator-gated per connection and not used; never derived from TCP state. Never turn absent into 0.
- Owner: Windows TCP PID high, name high for live process / unknown after exit race; Windows UDP table identifies only the local bound socket PID, not a remote flow owner; Linux always unknown.
- DNS: heuristic correlation (client IP + single pending query within 120 s, no resolver answer IP); confidence medium; never proof of which domain a connection used, and qname attaches only on new outbound non-DNS flow creation. Concurrent queries are dropped, not guessed.
- State: TCP conntrack/time-wait/delete and AF_PACKET FIN/RST observed; UDP/ICMP presence/timeout; Windows snapshot presence-based.
- Direction: high for non-loopback non-local vs local; `unknown` for loopback/ambiguous/missing local set; `transit` only router profile both endpoints non-local.

## 4. Semantics at the event boundary

- `flow_bytes`/`flow_packets`: sum of both directions observed by the source; present only if > 0; absent (not 0) when the source cannot observe them. AF_PACKET counts IP length (header + payload), not Ethernet framing.
- `direction`: `inbound` / `outbound` / `transit` (router profile only) / `unknown`. Loopback and non-classifiable flows are `unknown`; contract has no `local`.
- `flow_state`: `new`, `established`, `closed`, `expired`; TCP FIN closes AF_PACKET only after both directions saw FIN; conntrack closes at TIME_WAIT/CLOSE/delete. Eviction emits `expired` with `flow_truncated=true`.
- `timestamp`: close/expire/emit observation time. `flow_id`: stable hash of start 5-tuple; periodic updates (every 300 s, or +1 MiB / +100k packets) and final close reuse it with a newer timestamp.
- `flow_sensor`: `conntrack` / `af_packet` / `proc` / `etw` / `unknown`; degradation visible per event and heartbeat.
- Windows active source is `proc` (TCP owner table only): UDP is not emitted, counters are absent, EStats are not enabled automatically, and ETW is not a tuple producer; `flow_counters=unavailable`.
- Windows ETW data mapping (pure, not wired, not started): `ParseETWNetworkDataLine`/`MapETWNetworkData` accept the proposed helper `event_type=NETWORK_DATA` with `etw_id` 10/11/26/27/42/43/58/59, `pid`, canonical `saddr`/`sport`/`daddr`/`dport`; proto is derived from the event ID (TCP/UDP), family is validated against the ID (IPv4/IPv6), direction is send=outbound/recv=inbound except loopback=unknown. `size`/`seqnum`/`connid` are decoded but `flow_bytes`/`flow_packets` stay absent; state and close are not inferred from data events; `owner_process` is absent (PID only). `ConsumeETWNetworkDataStream` is the flow-owned stream consumer: skips/counts malformed lines, merges send+recv into one table entry, propagates reader/pipe errors when the helper exits, and lets unchanged flows expire on TCP/UDP idle timeouts (expired, never closed). This path is unit-tested only and is not connected to the active Windows source; helper, guard ETW and agent transport are not modified.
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
- Existing `aegis-ebpf/aegis_etw.c` consumes `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-Network` event ID 12 (IPv4 TCP connect attempt) only. Event 12 carries remote address/port and PID but no local endpoint; the helper writes `CONNECTION_ESTABLISHED` and the agent calls `EnrichByDst` on existing tuples. It is owner enrichment, not a tuple producer; it starts only in an Administrator/elevated session (`is_elevated` check). The helper was not changed in this iteration; guard ETW parsing accepts only process and `CONNECTION_ESTABLISHED` lines.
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

## 6. Limits, blocked gates and prerequisites

1. Accounting: counters require `nf_conntrack_acct=1`; default kernels have 0. The agent detects `/proc/sys/net/netfilter/nf_conntrack_acct`, exposes `flow_counters=unknown` when unavailable, and never invents zero. Events never carry counters; only the 5 s dump fills them, so flows closing before refresh legitimately have no counters (tested). Operational requirement: enable accounting explicitly on the host if byte/packet fields are required; do not enable automatically.
2. Liveness: ctnetlink bind succeeds without hooks; liveness monitor marks degraded and can fall back to bounded `/proc` poll (5 s, optional `DisableFallback`). Fallback never starts AF_PACKET or changes privileges automatically.
3. DNS: conntrack primary has no inline DNS; uses readable `/var/log/dnsmasq.log` (live tested in isolated container). AF_PACKET fallback parses inline UDP/53. Windows has no DNS source. Concurrent queries for one client are dropped/counted, never misattributed. Resolver log rotation hardening (`37b33e8`) is on `feat/sensors` and not in this base: handoff to owner.
4. Windows TCP/UDP/counters/ETW: TCP IPv4+IPv6 owner table live tested (3.01s/2.00s) with PID and resolved basename; loopback direction unknown; 5 s poll misses short flows; exit race leaves PID with blank `owner_process`. Windows UDP: `GetExtendedUdpTable` exposes only local bound endpoints (addr, port, PID), no remote endpoint/state/counters -> IPv4 and IPv6 UDP flows BLOCKED; live probe PASS (`TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv4` and `/ipv6`); no UDP is emitted and no direction/state is invented. Windows counters: owner table has none; TCP EStats are administrator-gated per connection, TCP-only, and not enabled automatically; Kernel-Network data events have a documented per-event `size` field but it is not mapped or summed into flow counters until live semantics are validated; counters remain absent, never derived from TCP state. Windows ETW: existing elevated helper consumes Kernel-Process plus Kernel-Network ID 12 (IPv4 TCP connect attempt, remote ip:port + PID) and only enriches owner on existing tuples; not a tuple producer. TDH schema confirms Kernel-Network data events 10/11 (TCPv4), 26/27 (TCPv6), 42/43 (UDPv4), 58/59 (UDPv6) with PID, size, saddr/daddr, sport/dport, seqnum, connid; flow-owned parser/mapper and JSONL stream consumer cover them with unit tests only. Ownership blocks wiring: `aegis-ebpf/` and `internal/guard/etw/` are WS-S, `internal/agent`/transport is WS-G; this lane did not modify them. The consumer is not connected or started because the current session is not elevated and WS-S/WS-G wiring is pending -> live G8a/G8b/G8e BLOCKED; UDP and counters remain absent/unknown on the active producer.
5. AF_PACKET fallback: no BPF filter, IPv4 only, all packets to userspace; not started when conntrack primary starts. Avoid on high-throughput links without a filter.
6. Owner lookup race: Windows process exit between table read and query leaves PID present and `owner_process` omitted; Linux sources never provide owner.
7. Router/OpenWrt: runtime BLOCKED (no real device). Unit/compile coverage only: transit direction classification, resolver log parser/polling, no device traffic; resolver log rotation and firewall integration unverified.
8. Real-traffic cost: controlled low-load Linux cost probe PASS (real proc poll, AF_PACKET capture, conntrack events/updates/refresh/closes at acct=0 and acct=1; numbers in section 5). High-rate/saturation and production-like load remain BLOCKED because the shared host had other lane containers active and no isolated heavy-load run was launched; no production CPU/memory budget claimed. Low-impact live Windows owner-table poll sample collected (8 held loopback connections, 20 iterations: 1.88 ms/op, 110,255 B/op, 553 allocs/op, 102 records/op); separate from synthetic benchmarks and from the still-unmeasured ETW producer cost.
9. Integrated E2E after new lane changes: BLOCKED for the new HEAD; the end-to-end agent -> Brain -> Frontend rerun is deferred to the next integration phase, after feature branches reach stable checkpoints. Prior G11 PASS is on integration tree `c757a65`/`f2e5847` with producer `c8a1fa5`, Windows host only, `flow_sensor=proc` without counters. Frontend fix `isZeroTraffic`/port unknown is on integration branch only.
10. GA: `NETWORK_FLOW` is NOT declared GA. Remaining capability/platform gates: Windows ETW/UDP/counters (WS-S/WS-G wiring and elevated live proof), real OpenWrt, high-rate/production-like cost, post-change integrated rerun.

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

### ETW tuple producer handoff (G8e, no live proof)

- Provider: `Microsoft-Windows-Kernel-Network`, GUID `7dd42a49-5329-4832-8dfd-43d979153a88`; existing helper also consumes `Microsoft-Windows-Kernel-Process`. Session elevation check on this host: `IsInRole(Administrator)` = False; no trace session was started.
- TDH schema of data events (verified locally, no elevation):

| Event ID | Family / protocol | Opcode | Fields |
|---|---|---|---|
| 10 / 11 | TCPv4 send / recv | 10 / 11 | PID u32, size u32, daddr u32, saddr u32, dport u16, sport u16, startime u32, endtime u32, seqnum u32, connid u32 |
| 26 / 27 | TCPv6 send / recv | 10 / 11 | PID u32, size u32, daddr 16-byte binary, saddr 16-byte binary, dport u16, sport u16, startime u32, endtime u32, seqnum u32, connid u32 |
| 42 / 43 | UDPv4 send / recv | 42 / 43 | PID u32, size u32, daddr u32, saddr u32, dport u16, sport u16, seqnum u32, connid u32 |
| 58 / 59 | UDPv6 send / recv | 42 / 43 | PID u32, size u32, daddr 16-byte binary, saddr 16-byte binary, dport u16, sport u16, seqnum u32, connid u32 |

- Additional events in the manifest: 12/28 connect attempt (existing helper handles ID 12 IPv4 only), 13/29 close, 15/31 established, 16/32 reconnect, 17 connect attempt failed, 18/34 protocol copy; none of 13/15/28/31/29/32 is mapped or emitted by the helper, so state/close stays unclaimed.
- Proposed extended-helper JSONL line (not yet emitted by `aegis-etw.c`): `{"event_type":"NETWORK_DATA","etw_id":42,"pid":200,"saddr":"10.0.0.5","sport":5353,"daddr":"10.0.0.10","dport":53,"size":54,"seqnum":1,"connid":2}`. The helper must convert uint32 IPv4 and 16-byte IPv6 `saddr`/`daddr` to canonical IP strings and pass the original event ID; it must not invent missing fields. Existing helper and guard parser are unchanged in this iteration.
- Ownership boundary (verified in `docs/PLAN_5.0/WS-S-sensors.md`, `WS-G-aegis-agent.md`, `WS-R-flow-visibility.md`): WS-S owns `aegis-ebpf/` and `internal/guard/{etw,fim,monitor,yara}/`; WS-G owns `internal/agent/**` outside WS-R/WS-S packages (including the subprocess transport); WS-R owns `internal/flow/**` and `docs/benchmarks/5.0/flow-capture.md`. This lane edits only `internal/flow/etw.go`, `etw_test.go` and this lane document, so wiring the helper/guard/transport needs WS-S/WS-G work.
- Mapping and consumer implemented and unit-tested only (`aegis-agent/internal/flow/etw.go`, `etw_test.go`): event ID -> TCP/UDP and IPv4/IPv6; family mismatch, zero PID/port, unspecified/zone/bad IP, wrong `event_type` or unsupported ID rejected; `src`/`dst` kept as sent by the kernel event; send=outbound, recv=inbound, loopback=unknown; PID copied; `flow_sensor=etw`; `owner_process` absent; `size` decoded but `flow_bytes`/`flow_packets` absent; no state/close inferred; idle expiry only. `ConsumeETWNetworkDataStream` reads helper JSONL lines into the flow table, skips/counts malformed lines, merges send+recv into one flow, propagates reader/pipe errors when the helper exits, and expires short sockets on TCP/UDP timeouts (state `expired`, not `closed`).
- `size` semantics: the provider message says "%2 bytes transmitted/received from saddr:sport to daddr:dport", so the TDH field `size` is a per-event reported size, not a verified flow total. Whether it is payload or packet size, whether retransmissions/offload/loopback duplicate it, and how to aggregate send+recv are unverified live; therefore it stays out of the event contract, no sum is computed, and `flow_counters` remains unknown/absent until a live semantic test proves an aggregation rule.
- Handoff for WS-S/WS-G wiring (acceptance tests): (1) helper enables Kernel-Network IPv4/IPv6 keywords and emits `NETWORK_DATA` lines for 10/11/26/27/42/43/58/59 with canonical `saddr`/`daddr`; it exits cleanly when not elevated and does not start a duplicate session; (2) guard `etw.ParseLine` or a dedicated stream forwards `NETWORK_DATA` without converting it to `CONNECTION_ESTABLISHED` and without inventing fields; process events stay intact; (3) transport owns helper spawn/stop/restart, closes stdout on process exit/cancel and calls `flow.ConsumeETWNetworkDataStream`; on session unavailable/insufficient permission/malformed drop counts it reports degraded health, not UDP support; (4) never start two ETW consumers for the same session; choose one session/consumer owner and document precedence with the TCP owner table; (5) live elevated tests on an isolated Windows host: UDPv4/v6 and TCPv4/v6 send/receive produce one flow per tuple with correct PID/direction/provenance, no counters/owner name/close invented, short socket expires on timeout, malformed line skipped/counted, killed helper returns EOF/pipe error with no phantom flows; (6) run real-traffic cost measurement separately, not in the owner-table poll benchmark. Do not enable EStats automatically. G8a/G8b/G8d/G8e stay BLOCKED until these run.

Handoff items (not edited here; require other ownership):
- **Frontend `isZeroTraffic`**: resolved on `feat/integration-frontend-network-flow` `c757a65` (missing counters shown as unknown, not zero traffic; port unknown filter fixed). Not present on `feat/network-flow`; integration owner keeps parity. Brain does not persist/expose `provenance`/`sampling` -> Brain owner.
- **Timestamp/FlowID semantics**: consumers key/dedupe on `(agent_id, flow_id, timestamp, flow_state)`, not `flow_id` alone; order by `timestamp`.
- **Loopback/direction**: `direction=unknown` on loopback is intentional; do not coerce to outbound/inbound.
- **Owner absence**: only Windows proc supplies `pid`/`owner_process`; keep missing owner unknown/blank, never fabricated.
- **Counters**: absent means unmeasured; do not chart as zero. Bidirectional-sum semantics (orig+reply) intentional.
- **DNS confidence**: display `dns_qname` as correlated hint; avoid enforcement attribution on concurrent queries.
- **Shared docs ownership**: `docs/benchmarks/5.0/flow-capture.md` still describes Windows ETW primary/counters, AF_PACKET BPF, and answer-IP DNS; owner must align it with actual producer (Windows TCP owner table only; ETW enrichment only; no UDP/counters). Not edited here.
- **Sensori resolver log rotation**: commit `37b33e8` (`fix(flow): bind resolver log reads to the opened inode`, on `feat/sensors`) adds `aegis-agent/internal/flow/resolverlog.go` and touches `agent.go`/`flow_linux.go`; it is not in this branch base. Sensori/agent flow owner must reconcile it with this lane's resolver-log polling in `agent/flow_linux.go`; no Sensori file edited here.
- **Windows ETW/UDP/counters owner (WS-S helper/guard + WS-G transport)**: to close G8a-G8e, use the ETW schema/handoff above: elevated Windows test host, extended helper/session emitting `NETWORK_DATA` (10/11, 26/27, 42/43, 58/59), guard/transport wiring calling `flow.ConsumeETWNetworkDataStream`, and live acceptance tests. Pure mapping lands in `f6f0bd8` and the stream consumer in `bf7fd18`; both are inactive and must not be described as a live producer. Do not treat the current ETW helper as a producer or enable EStats automatically.
- **Integration rerun**: after this lane's semantics changes (DNS ambiguity, liveness/accounting status, Windows IPv6/UDP limits), rerun isolated agent -> Brain -> Frontend on the merged tree in the next integration phase after feature branches reach stable checkpoints, before declaring the new HEAD integrated PASS.

## 8. Files changed in this lane

- `aegis-agent/internal/flow/conntrack.go`: corrected ctnetlink parser (IDs, nesting flags, status bits, protoinfo TCP state, IPv6, orig+reply counters, delete/dump closeOnly).
- `aegis-agent/internal/flow/flow.go`: direction, FIN both-way/RST/suppression, DNS gating/caps/ambiguity/sampling, sampling metadata, periodic/timestamp semantics, closeOnly, stats/source status, intrusive O(1) LRU eviction, both-leg enrichment, ICMP mapping.
- `aegis-agent/internal/flow/localips.go` (new): local IP discovery/canonicalization/direction helpers.
- `aegis-agent/internal/flow/packet.go`: SYN/FIN/RST flags.
- `aegis-agent/internal/flow/proc.go`, `proc_source.go`: nf_conntrack both legs/state skip, IPv4+IPv6 `/proc/net` parsing, dead-state skip, listener orientation.
- `aegis-agent/internal/flow/source_linux.go`: conntrack binding/groups/buffer/refresh dump, handshake/liveness monitor, `/proc` bounded fallback with options, accounting detection/status, AF_PACKET all interfaces, loopback outgoing skip, buffer, `sync.Once` fd close, `EINTR`/`ENOBUFS` handling; source order.
- `aegis-agent/internal/flow/source_other.go`: `StartSourcesWithOptions` degraded status on unsupported platform.
- `aegis-agent/internal/flow/source_windows.go`, `tcptable.go`: IPv4+IPv6 TCP owner table parsing, orientation/state skip, Windows PID->basename resolution; explicit comment that the UDP owner table has only local endpoints and is not a flow source.
- `aegis-agent/internal/flow/etw.go` (new): pure non-privileged mapper for Kernel-Network data events 10/11/26/27/42/43/58/59 (proposed `NETWORK_DATA` JSONL, canonical IPv4/IPv6, direction, PID, absent counters/close) and `ConsumeETWNetworkDataStream` consumer with malformed-line counting, send/recv merge, reader-error propagation and idle expiry.
- `aegis-agent/internal/agent/agent.go`: heartbeat fields for DNS correlation/ambiguity, source health/reason/fallback and counters; existing profile queue/local-IP/transit/resolver polling wiring.
- Tests: `flow_test.go`, `flow_quality_test.go`, `flow_load_test.go`, `source_linux_test.go`, `source_linux_cost_test.go` (new opt-in Linux live low-load cost probe: real proc poll, AF_PACKET capture, conntrack events/updates/5 s refresh/closes, acct=0/1, health/drop/sampling/flow counts), `source_windows_test.go` (live UDP owner-table probe and live TCP table poll benchmark), `etw_test.go` (non-privileged tests for all 8 data event IDs, loopback, 21 invalid cases, table merge/expiry/no counters, malformed stream lines, EOF/pipe error, short-socket timeout), `internal/agent/flow_linux_test.go` (primary DNS live test).
- This lane document only; no shared docs (`flow-capture.md` untouched), Brain, Frontend, schema, Sensori resolver-log files, WS-S `aegis_etw.c`/guard ETW or WS-G agent transport edits.
