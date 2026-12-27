# NETWORK_FLOW quality investigation (5.0 Wave 3)

Lane: `NETWORK_FLOW` end-to-end producer and event boundary.
Worktree: `.tmp/network-flow-wt`, branch `feat/network-flow`.
Commits: `6eb3dd2` (capture/attribution hardening), `c8a1fa5` (quality evidence), `12311bd` (Windows UDP probe and live poll benchmark), `f6f0bd8` (ETW network data mapper), `bf7fd18` (ETW stream consumer), `b15b432` (Linux live cost probe), `9750686` (Linux controlled low-load measurements), `ca796db` (sampler/DNS/state-limit hardening), `925e97d` (TCP table allocation bound), `6af3683` (Linux source stop/fallback lifecycle), `0fd904f` (record validation, owner/state consistency), `e0d06a5` (parser, counter and fallback status hardening), `be3195f` (bounded parser fuzz targets), plus the atomic follow-up commits on this branch (accounting/liveness/DNS, Windows IPv6, load benchmarks, report, Windows UDP limits, ETW schema/handoff, reliability/limits audit document), plus the resolver-log reconciliation commit (section 5, 2026-12-27). Base before this lane: `8613137`.
Ownership: agent flow producer/capture/lifecycle/attribution, flow tests, and this lane document.
Not changed: Brain/detection, Frontend, Sensori non-flow, `feat/sensors`, shared schema/API, `docs/benchmarks/5.0/flow-capture.md`, or the live stack `127.0.0.1:13000`.

Integration reference (read-only): branch `feat/integration-frontend-network-flow`, HEAD `c757a65 fix(frontend): keep unknown flow counters out of zero traffic`, merge `f2e5847` of `feat/frontend` (`731394f`) and `feat/network-flow` (`c8a1fa5`), matrix `docs/FRONTEND_READINESS_MATRIX.md`. The Frontend fix lives only on that branch; it is not part of `feat/network-flow`.

## 1. Gate verdict

Labels: `PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`. A `BLOCKED` gate has its real prerequisite listed; no synthetic benchmark or compile-only result is promoted to a live pass.

| Gate | Verdict | Evidence / prerequisite |
|---|---|---|
| G0 isolated worktree/branch and ownership | PASS | All work in `.tmp/network-flow-wt` on `feat/network-flow`; only `aegis-agent/internal/{flow,agent}` and this lane doc changed; resolver-log reconciliation (2026-12-27) stayed in the same ownership scope (`feat/sensors` read-only, unmodified and unpushed); no branch rewrites, merges, tags, deploy, or edits to Brain/Frontend/Sensori/shared docs/live stack. |
| G1 event contract and honest absences | PASS | `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` (includes NETWORK_FLOW linux/windows/netflow validates); `TestEventJSONHonestAbsences` proves counters/owner are omitted, not zeroed. |
| G2 semantics, lifecycle, DNS logic, concurrency | PASS | New HEAD `6af3683`: host `go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/` PASS (flow 8.498s, agent 3.164s, event 1.854s); `go vet` host/Linux/Windows PASS; Linux/Windows builds PASS; deterministic coverage added in `ca796db`/`925e97d`/`6af3683` for sampler rate/rollover/64 cap/backward clock/concurrency exact totals, sampled-out DNS provenance, snapshot boundary, canonical post-close cap/prune, invalid/duplicate/expiry/LRU limits, ambiguous owner enrichment, malformed TCP table count bounds, and Linux stop/restart workers/fds. Contract check `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS`. Deeper audit on final HEAD `e0d06a5`: `go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/` PASS (7.796s/2.530s/1.417s), `GOARCH=386 go test ./internal/flow/` PASS 5.972s, host/Linux/Windows/386 vet PASS, five-target cross-builds PASS; added deterministic regressions for malformed records/counters/attributes/DNS names/listeners/partial snapshots/owner/state/enrichment/close suppression (section 5). Final closure verification on code HEAD `be3195f` (production code unchanged from `e0d06a5`; fuzz test file added): `go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/` PASS (flow 7.771s, agent 2.023s, event 1.398s), `GOARCH=386 go test -count=1 ./internal/flow/` PASS 5.827s, host/Linux/Windows/386 `go vet` PASS, five-target cross-builds PASS, `check-contract.py` ALL PASS, bounded fuzz 4 targets x 3 s `-parallel=2` PASS (section 5). Reconciliation HEAD (2026-12-27): host `go test`/race PASS (flow 5.922s/8.177s, agent 1.979s/3.019s, event 0.544s/1.384s), 386 flow test PASS 5.919s, host/Linux/Windows/386 vet PASS, five-target `go build ./...` PASS, contract ALL PASS, fuzz 4x3 s PASS, `git diff --check` exit 0; Linux container deterministic and live resolver, AF_PACKET and proc checks PASS (section 5). |
| G3 Linux live conntrack counters and close lifecycle | PASS (with prerequisites) | Rerun on new HEAD `6af3683` in disposable privileged container (`aegis-w3-aegis-brain:latest`, temporary `iptables` package install inside the container only), fresh `unshare -n`, `lo` up, `iptables -t filter -A INPUT -m conntrack --ctstate NEW -j ACCEPT`, `nf_conntrack_acct=1` set inside that netns (never by the agent): `TestLinuxConntrackLiveLoopback` PASS 8.72s (loopback 512 B + refresh; closed after FIN; counters bytes>512/packets>=4; no duplicate after destroy); `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s (closed before first dump: counters omitted, no `flow_bytes`/`flow_packets`). Prerequisites: root/CAP_NET_ADMIN, ctnetlink, active conntrack hook, `nf_conntrack_acct=1`. Final closure HEAD `be3195f` full rerun in a new disposable isolated container `nf-audit-live-20261226b`: `TestLinuxProcNetLiveLoopback` PASS 0.03s, `TestLinuxConntrackLiveLoopback` PASS 8.72s, `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s under hooks and acct=1; `TestLinuxSourceStopReleasesWorkers` PASS 2.16s (section 5). |
| G4 Linux default kernels with `nf_conntrack_acct=0` | PASS (honest absence) | Rerun on new HEAD `6af3683` in fresh `unshare -n` with active hooks and `nf_conntrack_acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.49s; ctnetlink dump/events carry no counters; counters stay absent on wire and `flow_counters=unknown`; parser does not invent zero. Kernel sysctl is never changed by the agent. Final closure HEAD `be3195f`: clean fresh `unshare -n` with hooks active and `nf_conntrack_acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.49s; `SourceHealth=ok`, `Counters=unavailable_acct_off`; closed event omits counters (section 5). |
| G5 Linux source liveness and fallback | PASS | Unit + live: conntrack initial handshake/liveness monitor (`/proc/net/dev` vs ctnetlink records), explicit degraded status when hooks are absent or primary produces no events, bounded `/proc` fallback (5 s poll, `SourceOptions{DisableFallback:true}` test); on new HEAD `6af3683` clean no-hooks namespace rerun `TestLinuxConntrackLivenessFallback` PASS 1.88s (disabled 0.77s, active 0.84s), degraded reason/fallback asserted; `TestLinuxProcNetLiveLoopback` PASS 0.03s; new `TestLinuxSourceStopReleasesWorkers` PASS 2.20s on new HEAD (AF_PACKET 3 start/stop cycles 1.66s, conntrack stop 0.54s, marker/fd checks). Hooks namespace runs assert `SourceHealth=ok` and the exact `Counters` mode (`conntrack_dump_refresh` at acct=1, `unavailable_acct_off` at acct=0). Final closure HEAD `be3195f`: `TestLinuxConntrackLivenessFallback` PASS 1.90s (disabled 0.77s, active 0.88s), `TestLinuxProcNetLiveLoopback` PASS 0.03s, `TestLinuxSourceStopReleasesWorkers` PASS 2.16s (AF_PACKET 1.63s, conntrack 0.53s), `TestLinuxStartSourcesStartupProcFallbackStatus` PASS 0.00s as unprivileged `nobody` (asserts degraded `push_sources_unavailable`, fallback `proc`, counters `unavailable`). |
| G6 Linux proc, AF_PACKET and DNS paths | PASS per component | New HEAD `6af3683` rerun: `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s, `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.25s, `TestLinuxProcNetLiveLoopback` PASS 0.03s; conntrack live tests PASS under hooks/acct=1. Lifecycle now uses a 500 ms `SO_RCVTIMEO` receive loop and a `WaitGroup` that closes the descriptor only after workers stop; `EINTR`/`ENOBUFS` check context/stop, fatal AF_PACKET receive error sets degraded and optionally starts the bounded proc fallback. Prior hooks+acct=1 resolver-log-with-conntrack-primary PASS 0.80s remains historical evidence; resolver-log polling was not modified in this audit. Final closure HEAD `be3195f`: `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s, `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.25s, `TestLinuxProcNetLiveLoopback` PASS 0.03s, conntrack live tests PASS under hooks/acct=1; resolver-log-with-conntrack-primary PASS 0.80s remains historical and was not rerun on `be3195f` (section 5). Reconciliation HEAD (2026-12-27): live resolver with conntrack primary rerun PASS 0.80s; AF_PACKET all-interfaces PASS 0.27s then 0.24s; AF_PACKET DNS correlation PASS 0.25s; proc loopback PASS 0.03s; `TestLinuxSourceStopReleasesWorkers` first combined container run failed at 3.37s, isolated PASS 3.46s and combined rerun PASS 3.96s (untouched threshold-based test, shared-host timing) (section 5). |
| G7 Windows live TCP owner table (IPv4+IPv6) | PASS on this Windows host | `TestWindowsTCPTableSeesLiveConnection` PASS 3.00s (IPv4 loopback TCP; tuple, state, `OwnerPID > 0`, `OwnerProcess` non-empty); `TestWindowsTCP6TableSeesLiveConnection` PASS 2.00s (IPv6 loopback TCP owner table parsed and resolved). |
| G8a Windows UDP IPv4 | BLOCKED (live source); non-privileged parser PASS-unit | Active Windows source is TCP owner table poll (`flow_sensor=proc`). `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) exposes only local bound endpoints (local addr, local port, PID), with no remote address, state or counters, so it cannot form a UDP 5-tuple. Live probe `TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv4` PASS 0.01s (connected UDP socket present as local endpoint; partial record without remote rejected by `Valid()`); producer emits no UDP. TDH schema confirms Kernel-Network UDPv4 send/receive events 42/43 carry PID, size, saddr/daddr, sport/dport, seqnum, connid; pure mapper `ParseETWNetworkDataLine`/`MapETWNetworkData` covers both and is unit-tested, but it is not started: the current session is not elevated and the helper does not emit `NETWORK_DATA`. Prerequisite: elevated Windows test host, extended owned helper/session, agent wiring and live UDP test. |
| G8b Windows UDP IPv6 | BLOCKED (live source); non-privileged parser PASS-unit | Same API limit for IPv6 (`MIB_UDP6ROW_OWNER_PID` 28-byte rows: local addr, scope, local port, PID; no remote). Live probe `TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv6` PASS 0.00s on this host (IPv6 loopback available). TDH schema shows events 58/59 have 16-byte binary `saddr`/`daddr`, `sport`/`dport` uint16, PID, size, seqnum, connid; pure mapping covers both and is unit-tested, not active. Prerequisite: elevated Windows test host, extended owned helper/session, agent wiring and live IPv6 UDP test. |
| G8c Windows owner attribution | PASS live for TCP IPv4+IPv6; BLOCKED for UDP flow owner | TCP owner table: `OwnerPID > 0` and resolved executable basename live on IPv4 (3.01s) and IPv6 (2.00s) loopback; PID is resolved per unique PID per poll, process exit race leaves PID with blank `owner_process`. UDP owner table identifies only the process that bound the local UDP socket (`dwOwningPid`), not the owner of a remote UDP flow (no remote tuple); so no UDP flow owner is claimed. ETW network data events carry `PID` only (no process name); mapper copies PID and leaves `owner_process` empty (unit-test only, not live). |
| G8d Windows counters | BLOCKED (source limit; ETW counters unverified) | TCP owner table rows carry no byte/packet counters; live IPv6 test asserts counters stay absent/zero in record and omitted on wire. TCP extended statistics (`GetPerTcpConnectionEStats`/`GetPerTcp6ConnectionEStats`) are disabled by default, must be enabled per connection with `SetPerTcpConnectionEStats`/`SetPerTcp6ConnectionEStats` by an Administrator (mutates connection state), and are TCP-only; no UDP per-flow counters API. Kernel-Network data events do expose a documented `size` (uint32) field, but it is decoded and deliberately not mapped to `flow_bytes`/`flow_packets` until live validation covers retransmit, offload, loopback duplication and event volume; mapper unit tests assert counters stay absent. Not derived from TCP state and never invented; counters remain unknown/absent. |
| G8e Windows ETW tuple producer | BLOCKED live; schema + mapper + stream consumer PASS-unit | Ownership audit: `aegis-ebpf/` and `aegis-agent/internal/guard/etw/` belong to WS-S; `internal/agent`/transport belongs to WS-G; WS-R/this lane owns `internal/flow/**` and this lane doc. Neither the helper nor guard/transport was changed. Existing `aegis-etw.exe` consumes `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-Network` event ID 12 (IPv4 TCP connect attempt, remote ip:port + PID only); agent only calls `EnrichByDst` on `CONNECTION_ESTABLISHED` to enrich owner of an existing flow tuple. It has no local tuple, IPv6, UDP or counters and must not be called a tuple producer. TDH metadata read locally (no elevation, no trace session) confirms Kernel-Network data events: 10/11 TCPv4 send/recv, 26/27 TCPv6 send/recv, 42/43 UDPv4 send/recv, 58/59 UDPv6 send/recv; fields `PID` uint32, `size` uint32, `daddr`/`saddr` uint32 (IPv4) or 16-byte binary (IPv6), `dport`/`sport` uint16, `seqnum` uint32, `connid` uint32 (10/26 also `startime`/`endtime` uint32). Events 13/15/28/31/29/32 (close/established/reconnect) exist but are not mapped without live proof. Flow-owned code in `aegis-agent/internal/flow/etw.go` (`ParseETWNetworkDataLine`, `MapETWNetworkData`, `ConsumeETWNetworkDataStream`) maps the 8 data events to 4-tuple+proto, send=outbound/recv=inbound direction (loopback unknown), PID and `flow_sensor=etw`; the stream consumer skips/counts malformed lines, merges send+recv into one flow, propagates pipe errors and expires short flows on protocol timeout without invented close/owner/counters. Unit tests cover all IDs, loopback, 21 invalid cases, malformed lines, EOF/pipe error and short socket. It is not connected to the helper/guard/agent transport and is not started. Live ETW requires an Administrator token and a helper extension/session decision; current session is not elevated (`IsInRole(Administrator)` = False), so no live proof: prerequisite elevated Windows test host, WS-S/WS-G wiring and live test. |
| G9 Linux endpoint DNS | PASS (resolver log primary / AF_PACKET fallback) | Conntrack primary has no inline DNS; agent polls `/var/log/dnsmasq.log` while conntrack is active. Live isolated test `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s: dnsmasq query line -> `ObserveDNS` -> new outbound conntrack flow gets `dns_qname` and `direction=outbound`. AF_PACKET fallback inline UDP/53 live `TestLinuxAFPacketLiveDNSCorrelation` PASS (3.30s with acct=1, 0.24s clean). Concurrent pending queries for one client are all dropped and counted `flow_dns_ambiguous`; no FIFO guess. Reconciliation HEAD (2026-12-27): resolver polling now uses inode-bound `TailResolverLog`/`ResolverLogState` from `feat/sensors` (`37b33e8`/`8f0746c`) reviewed/adapted: rotation via `os.SameFile`, truncate reset, partial-line wait, 64 KiB oversized skip, missing-file cursor preservation, 4096 queries/poll cap, push-active polling; deterministic flow/agent tests and live container test PASS 0.80s. Limit: resolver log must be readable and dnsmasq must log queries; copytruncate/same-inode rewrite above old offset undetectable; still correlation, never proof or process attribution. |
| G10 Linux router/OpenWrt transit and resolver log | BLOCKED runtime; PASS unit | Router profile (`transit` direction when both endpoints non-local, local-IP refresh, resolver-log polling independent of push source) compile-checked and unit-tested (`flow_quality_test.go`, `flow_test.go`, `go build` linux amd64/arm64/arm/mipsle). No router hardware/OpenWrt runtime. Resolver tailer rotation/oversized handling now reconciled in this branch (unit + container live tests); no router hardware/OpenWrt runtime. Prerequisite: real device with readable resolver log and real traffic. |
| G11 load, memory, eviction and conntrack cost | PASS controlled low-load (prior report) + targeted live checks + synthetic; PASS live Windows poll sample; BLOCKED realistic/high-rate/ETW | Categories kept separate: (1) controlled low-load Linux real path: previous final report on `9750686`/`b15b432` (3 disposable containers, fresh netns, small tables, loopback traffic) remains the reference and was not repeated; proc poll avg 1.795 ms/poll, AF_PACKET 120 packets/8 flows in 5.77 ms CPU, conntrack one 5 s refresh with 32 held flows 5.79-6.61 ms CPU (~0.11-0.12% of one core), bounded traffic only; limits: WSL2, container/netns, loopback, not production. (2) Targeted live checks on new HEAD `6af3683`: conntrack counters/short flow/no-accounting, liveness/fallback, proc, AF_PACKET and lifecycle all PASS (timings in G3-G6); no heavy load. (3) Synthetic microbenchmarks (unchanged): O(1) LRU ~1.33/1.37 us at caps 4096/10000, memory ~507/504 B/flow, conntrack parse 417 ns/msg, synthetic dump 835 ns/entry; not real traffic. (4) Windows real-API owner-table sample (prior): 1.88 ms/op, 110,255 B/op, 553 allocs/op, 102 records/op; not ETW producer cost. (5) Realistic/high-rate/saturation/production-like load: BLOCKED; `docker stats --no-stream` during this audit showed other lane containers active (`aegis-w3-*`, `aegis-*`, `aegis-ui-*`), so no safe non-concurrent window was available and no stress was launched. ETW producer CPU/memory/event-rate cost remains unmeasured -> BLOCKED. (6) Deeper audit on 2026-12-26 rechecked `docker ps`: other-lane containers (`aegis-w3-*`, `aegis-*`, `aegis-ui-*`) were still active; no heavy/realistic/stress benchmark was run. Only lightweight parser/proc/conntrack correctness live tests on new HEAD `e0d06a5` were run in a disposable isolated container. Final closure on code HEAD `be3195f` reran the full bounded Linux correctness suite (proc, conntrack acct=1/acct=0, liveness/fallback, AF_PACKET/DNS, lifecycle) in disposable containers; no load or stress benchmark was launched (section 5). |
| G12 integrated agent -> Brain -> Frontend (G11 in Frontend matrix) | PASS on integration branch tree; BLOCKED for new HEAD until next integration phase | Integration branch `c757a65` (merge of `f2e5847`, producer `c8a1fa5`) on one Windows host: isolated Brain, compiled Windows agent, enrollment, real flows through UI, fields verified; matrix records 7/7 PASS. Scope: Windows `flow_sensor=proc` only, no counters, no Linux/router. Because this lane changed DNS/strategy semantics, heartbeat fields and Windows UDP/owner/counter evidence after `c8a1fa5`, the integrated run was NOT repeated on the new HEAD: the end-to-end agent -> Brain -> Frontend rerun is deferred to the next integration phase, after feature branches reach stable checkpoints. Future rerun test list now also includes: if WS-S/WS-G wire the ETW producer, assert one `NETWORK_FLOW` event per tuple with `flow_sensor=etw`, PID, direction, absent counters/owner name and idle `expired` state (no fabricated close) for Windows TCP/UDP IPv4/IPv6; without that wiring, E2E remains `flow_sensor=proc` TCP only. Gate remains BLOCKED for the new HEAD; no payload/schema change, event shape stable. |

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
| Windows UDP missing and ETW called a producer | UDP owner table has local endpoints only; helper consumes only Kernel-Network ID 12 (remote + PID). | Added pure, non-privileged mapping for Kernel-Network data events 10/11/26/27/42/43/58/59 (4-tuple, direction, PID); UDP and counters remain absent/unknown on the active producer; technical handoff records schema, prerequisites and gates. |

## 3. Platform x field matrix

Labels: PASS-live = real OS/kernel in this lane; PASS-unit = deterministic unit test; N/A-absent = source cannot supply and field is omitted, never zero; BLOCKED = unverified path.

| Platform / source | 5-tuple + proto | Direction | State / close | Bytes + packets | PID / owner_process | DNS qname | Prerequisites | Tests | Limits |
|---|---|---|---|---|---|---|---|---|---|
| Linux conntrack netlink | IPv4+IPv6 TCP/UDP/ICMP; PASS-live | Local-IP classification; loopback `unknown`; PASS-live | NEW/ESTABLISHED; TIME_WAIT/CLOSE/delete closed; PASS-live | Orig+reply from dump; absent if `acct=0` or before first refresh; PASS-live acct=1 and acct=0 | N/A-absent | N/A inline; resolver log on Linux | root/CAP_NET_ADMIN, ctnetlink, conntrack hook, `acct=1` for counters | unit fixtures + privileged container PASS 8.72s / short-flow 0.26s / no-acct 0.50s; low-load cost probe PASS acct=0/1 (section 5) | Events omit counters; short flows before dump lack counters; hooks absent -> degraded/liveness fallback; controlled low-load real cost measured; high-rate/production cost unmeasured (BLOCKED) |
| Linux AF_PACKET fallback | IPv4 TCP/UDP/ICMP (EtherType 0x0800; no IPv6/VLAN); PASS-live | Local-IP set; loopback unknown; external outbound; PASS-live | SYN/new, SYN+ACK/established, FIN both ways, RST immediate; PASS-unit+live | Per-packet deltas, both directions summed (IP bytes); PASS-live | N/A-absent | Inline UDP/53 question parser; PASS-live correlation | root/CAP_NET_RAW; binds all interfaces | live container PASS all-interfaces + DNS; low-load cost probe 120 packets/8 flows, 5.77 ms CPU, 0 missed (section 5) | No BPF filter (all packets to userspace -> CPU risk); not started when conntrack primary starts; only bounded low-load cost measured |
| Linux proc / nf_conntrack fallback | `/proc/net/nf_conntrack` else `/proc/net/{tcp,tcp6,udp,udp6}`; PASS-live | Listener-port orientation; both loopback unknown; PASS-live | ESTABLISHED/NEW; dead/LISTEN skip; close after 2 missing 5 s snapshots; PASS-live | nf_conntrack only both legs; `/proc/net/tcp*` produces absent counters | N/A-absent | N/A | readable proc files | live container PASS 0.03s; low-load cost probe 8 flows avg 1.795 ms/poll (section 5) | 5 s poll misses short flows; no owner/counters on proc files; only bounded low-load cost measured |
| Linux router profile (OpenWrt) | Same sources + transit classification | `transit` only both endpoints non-local; PASS-unit | Same sources | Same sources | N/A-absent | dnsmasq query log `/var/log/dnsmasq.log` parsed and polled with push active; PASS-unit | readable resolver log | compile/vet/unit only | BLOCKED: no real router/OpenWrt; resolver rotation/oversized handling reconciled in this branch (section 5); no answer-IP correlation |
| Windows TCP owner table (`flow_sensor=proc`) | IPv4+IPv6 TCP only; listener-port orientation; PASS-live IPv4 loopback (3.01s) and IPv6 loopback (2.00s) | Loopback unknown; listener inbound else outbound; PASS-unit+live | SYN new; ESTABLISHED/closing; dead/LISTEN/TIME_WAIT/CLOSED/DELETE_TCB skipped; snapshot disappearance closes after 2 polls; PASS-unit+live | N/A-absent; no counters in table; EStats admin-gated and not enabled; PASS-live absence assertion | PID + executable basename resolved in poll; PASS-live non-empty both IPv4/IPv6; exit race can omit process name | N/A-absent | normal user; no ETW elevation needed | unit + Windows host live IPv4/IPv6 PASS; live poll benchmark 1.88 ms/op, 102 records/op, 110 KB/op, 553 allocs/op | TCP only; no counters/UDP; short flows between 5 s polls missed; exit race can omit owner process; real-traffic budget unmeasured; poll benchmark is not ETW producer cost |
| Windows UDP owner table (investigated, not a flow source) | IPv4+IPv6 local bound endpoints only (addr, port, PID); no remote tuple; live probe PASS 0.01s | Not derivable without remote; never invented | N/A: connectionless; not invented | N/A-absent | local bound socket PID only, not flow owner; PASS-live probe | N/A | normal user read for local table; remote tuple needs ETW/packet capture | live probe IPv4+IPv6 PASS; producer emits no UDP | BLOCKED IPv4 and IPv6 UDP flows: pure ETW mapper for 42/43 and 58/59 PASS-unit but inactive; needs elevated helper/session + live test |
| Windows ETW network data events (schema + mapper + flow stream consumer, not wired, not started) | IPv4+IPv6 TCP+UDP 4-tuple+proto from Kernel-Network IDs 10/11/26/27/42/43/58/59; TDH schema verified; PASS-unit parser and `ConsumeETWNetworkDataStream` (inactive) | send=outbound, recv=inbound; loopback unknown; PASS-unit | not mapped: close/established events 13/15/28/31/29/32 exist but unverified; data stream expiry uses protocol idle timeout, no close invented; PASS-unit | N/A-absent: `size` uint32 is per-event reported size, not proven flow total; not mapped/aggregated; PASS-unit absence | PID from event mapped PASS-unit; no process name (`owner_process` absent) | N/A | Administrator token for Kernel-Network trace session; WS-S helper extension emitting `NETWORK_DATA` JSONL; WS-G/guard transport wiring; live elevated host | unit tests all 8 IDs, loopback, 21 invalid cases, malformed stream lines, EOF/pipe error, short-socket timeout, merge/expiry/no counters; no live ETW run | BLOCKED live: current session not elevated; helper/guard/transport owned by WS-S/WS-G and not modified; helper extension and session architecture not chosen; cost unmeasured; no UDP/counter claim on active producer |
| Windows ETW (existing helper, enrichment only) | No tuple producer: Kernel-Network ID 12 gives remote ip:port + PID only (IPv4 TCP connect attempt); no local endpoint, IPv6, UDP or counters; events 15/31 established exist but helper does not emit them | not supplied; agent enriches existing tuple owner by remote host:port on CONNECTION_ESTABLISHED | not supplied | not supplied | PID/name from helper on existing tuple; PASS-unit | N/A | Administrator kernel trace session; current session not elevated | unit only; no live ETW run | BLOCKED as producer; `flow-capture.md` ETW primary/counters claim not true |
| Other OS (`source_other.go`) | no source (declared) | — | — | — | — | — | — | compile only; degraded unsupported_platform | Not covered. |

Provenance/confidence:
- 5-tuple/proto: high (kernel source or packet header).
- Counters: high when present (conntrack dump acct=1 or AF_PACKET); unknown when absent (acct=0, pre-refresh close, proc files, Windows TCP/UDP owner tables). Windows TCP EStats are administrator-gated per connection and not used; never derived from TCP state. Never turn absent into 0.
- Owner: Windows TCP PID high, name high for live process / unknown after exit race; Windows UDP table identifies only the local bound socket PID, not a remote flow owner; Linux always unknown.
- DNS: heuristic correlation (client IP + single pending query within 120 s, no resolver answer IP); confidence medium; never proof of which domain a connection used, and qname attaches only on new outbound non-DNS flow creation. Concurrent queries are dropped, not guessed. Resolver tailer is inode-bound with a 64 KiB line cap and a 4096 queries/poll bound (section 5).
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

## 6. Limits, blocked gates and prerequisites

1. Accounting: counters require `nf_conntrack_acct=1`; default kernels have 0. The agent detects `/proc/sys/net/netfilter/nf_conntrack_acct`, exposes `flow_counters=unknown` when unavailable, and never invents zero. Events never carry counters; only the 5 s dump fills them, so flows closing before refresh legitimately have no counters (tested). Operational requirement: enable accounting explicitly on the host if byte/packet fields are required; do not enable automatically.
2. Liveness: ctnetlink bind succeeds without hooks; liveness monitor marks degraded and can fall back to bounded `/proc` poll (5 s, optional `DisableFallback`). Fallback never starts AF_PACKET or changes privileges automatically.
3. DNS: conntrack primary has no inline DNS; uses readable `/var/log/dnsmasq.log` (live tested in isolated container). AF_PACKET fallback parses inline UDP/53. Windows has no DNS source. Concurrent queries for one client are dropped/counted, never misattributed; a sampled-out outbound non-DNS flow consumes its pending name as orphan/ambiguous instead of leaking it to a later flow (`ca796db`). Correlation is client+time window, not answer-IP proof. Resolver polling uses an inode-bound tailer (`TailResolverLog` + `ResolverLogState`, adopted from Sensori `37b33e8`/`8f0746c` with review): follows rotation via `os.SameFile`, resets offset on truncation, waits for complete lines, skips lines >64 KiB with a debug count, preserves cursor across missing files, caps 4096 queries per poll, and runs every 5 s tick independent of the push source; on read error it adopts already-parsed queries before returning. Limits: copytruncate/same-inode rewrite above the old offset is undetectable; the log path is fixed (`/var/log/dnsmasq.log`); oversized-line count is debug log only, not a heartbeat metric; correlation is not process or answer-IP proof.
4. Windows TCP/UDP/counters/ETW: TCP IPv4+IPv6 owner table live tested (3.01s/2.00s) with PID and resolved basename; loopback direction unknown; 5 s poll misses short flows; exit race leaves PID with blank `owner_process`. Windows UDP: `GetExtendedUdpTable` exposes only local bound endpoints (addr, port, PID), no remote endpoint/state/counters -> IPv4 and IPv6 UDP flows BLOCKED; live probe PASS (`TestWindowsUDPOwnerTableHasNoRemoteEndpoint/ipv4` and `/ipv6`); no UDP is emitted and no direction/state is invented. Windows counters: owner table has none; TCP EStats are administrator-gated per connection, TCP-only, and not enabled automatically; Kernel-Network data events have a documented per-event `size` field but it is not mapped or summed into flow counters until live semantics are validated; counters remain absent, never derived from TCP state. Windows ETW: existing elevated helper consumes Kernel-Process plus Kernel-Network ID 12 (IPv4 TCP connect attempt, remote ip:port + PID) and only enriches owner on existing tuples; not a tuple producer. TDH schema confirms Kernel-Network data events 10/11 (TCPv4), 26/27 (TCPv6), 42/43 (UDPv4), 58/59 (UDPv6) with PID, size, saddr/daddr, sport/dport, seqnum, connid; flow-owned parser/mapper and JSONL stream consumer cover them with unit tests only. Ownership blocks wiring: `aegis-ebpf/` and `internal/guard/etw/` are WS-S, `internal/agent`/transport is WS-G; this lane did not modify them. The consumer is not connected or started because the current session is not elevated and WS-S/WS-G wiring is pending -> live G8a/G8b/G8e BLOCKED; UDP and counters remain absent/unknown on the active producer.
5. AF_PACKET fallback: no BPF filter, IPv4 only, all packets to userspace; not started when conntrack primary starts. Avoid on high-throughput links without a filter.
6. Owner lookup race: Windows process exit between table read and query leaves PID present and `owner_process` omitted; Linux sources never provide owner.
7. Router/OpenWrt: runtime BLOCKED (no real device). Unit/compile coverage only: transit direction classification, resolver log parser/polling, inode-bound rotation/oversized-line handling (unit + container live tests); no device traffic; firewall integration unverified.
8. Real-traffic cost: controlled low-load Linux cost probe PASS on `9750686`/`b15b432` (real proc poll, AF_PACKET capture, conntrack events/updates/refresh/closes at acct=0 and acct=1; numbers in section 5), with declared limits: WSL2 kernel, container/netns, loopback traffic and small tables. It was not repeated on `6af3683`; targeted live checks on the new HEAD passed, while high-rate/saturation/realistic/production-like load remains BLOCKED because the shared host had other lane containers active and no isolated heavy-load run was launched; no production CPU/memory budget claimed. Low-impact live Windows owner-table poll sample collected (8 held loopback connections, 20 iterations: 1.88 ms/op, 110,255 B/op, 553 allocs/op, 102 records/op); separate from synthetic benchmarks and from the still-unmeasured ETW producer cost.
9. Integrated E2E after new lane changes: BLOCKED for the new HEAD; the end-to-end agent -> Brain -> Frontend rerun is deferred to the next integration phase, after feature branches reach stable checkpoints. Prior G11 PASS is on integration tree `c757a65`/`f2e5847` with producer `c8a1fa5`, Windows host only, `flow_sensor=proc` without counters. Frontend fix `isZeroTraffic`/port unknown is on integration branch only.
10. Observability gap (producer -> operator): heartbeat carries `flow_*` counters, but `Table.Stats().Dropped` (invalid records, same value as `BadRecord`) is not sent separately from `flow_bad_record`; full-queue drops are the separate agent `flowDropped`/`flow_dropped`; post-queue send failures are logged only, not counted; conntrack `recvErrors` and AF_PACKET `ENOBUFS` drops are not exposed as source drop counters; ETW `ETWStreamStats` is returned but unconsumed because helper/guard/transport are not wired. No `aegis_flow_*` exposition was found in `aegis-brain` in this worktree. Required field/emission/consumption/owner contract is in the observability table in section 5 (`Deeper GA-oriented audit`): stable Brain mapping of heartbeat `flow_*` metrics (active, emitted, evicted, sampled, sample_factor, bad_record, dropped/queue-full, DNS counters, source health/reason/fallback/counters) without conflating invalid records, evicted flows and channel/send drops; UI/API/Brain files are outside this lane and were not edited. Linux startup proc fallback now sets `SourceFallback=proc` (`e0d06a5`); runtime fallback already did.
11. GA: `NETWORK_FLOW` is NOT declared GA and is not near GA: remaining capability/platform gates are Windows ETW/UDP/counters (WS-S/WS-G wiring and elevated live proof), real OpenWrt, high-rate/realistic/production-like cost, post-change integrated rerun on new HEAD, and observability mapping above. Correctness tests and targeted live regressions do not close those gates.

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
- **Sensori resolver log rotation (reconciled on `feat/network-flow`)**: Sensori commits `37b33e8` (`fix(flow): bind resolver log reads to the opened inode`) and `8f0746c` (push-active resolver polling) on `feat/sensors` were used as reference and adapted into `aegis-agent/internal/flow/resolverlog.go` and `agent/flow_resolver.go` (section 5, 2026-12-27). `feat/sensors` remains untouched and unpushed; `flow-capture.md` on that branch still describes this lane's hardening as unmerged and must be synchronized by the integration owner at integration time.
- **Windows ETW/UDP/counters owner (WS-S helper/guard + WS-G transport)**: to close G8a-G8e, use the ETW schema/handoff above: elevated Windows test host, extended helper/session emitting `NETWORK_DATA` (10/11, 26/27, 42/43, 58/59), guard/transport wiring calling `flow.ConsumeETWNetworkDataStream`, and live acceptance tests. Pure mapping lands in `f6f0bd8` and the stream consumer in `bf7fd18`; both are inactive and must not be described as a live producer. Do not treat the current ETW helper as a producer or enable EStats automatically.
- **Observability mapping (WS-G/Brain)**: the agent heartbeat already exposes `flow_*` fields, but Brain has no `aegis_flow_*` mapping in this worktree and `Table.Stats().Dropped` is only represented through `flow_bad_record`; channel-full `flow_dropped` and post-queue send failures need an explicit, documented contract/counter split. Do not change flow semantics to fit a UI; reconcile on the integration owner side.
- **Integration rerun**: after this lane's semantics changes (DNS ambiguity, liveness/accounting status, Windows IPv6/UDP limits, sampler/DNS/close-suppression limits, Linux source stop lifecycle), rerun isolated agent -> Brain -> Frontend on the merged tree in the next integration phase after feature branches reach stable checkpoints, before declaring the new HEAD integrated PASS.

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
- `aegis-agent/internal/flow/etw.go` (new): pure non-privileged mapper for Kernel-Network data events 10/11/26/27/42/43/58/59 (proposed `NETWORK_DATA` JSONL, canonical IPv4/IPv6, direction, PID, absent counters/close) and `ConsumeETWNetworkDataStream` consumer with malformed-line counting, send/recv merge, reader-error propagation and idle expiry.
- `aegis-agent/internal/flow/resolverlog.go` (new): inode-bound resolver-log tailer with `ResolverLogState`/`TailResolverLog`, complete-line wait, 64 KiB oversized skip, truncate reset, missing-file cursor preservation, 4096 queries/poll cap, and queries returned with read error.
- `aegis-agent/internal/flow/resolverlog_test.go` (new): 7 deterministic tailer tests (oversized, partial lines, rotation/truncate, missing/recreated file, query bound, guards).
- `aegis-agent/internal/agent/flow_resolver.go` (new): shared `pollFlows` and `pollResolverLog`; resolver poll independent of push source, query adoption before error return, debug oversized/error logs, nil guards.
- `aegis-agent/internal/agent/flow_resolver_test.go` (new): 4 agent resolver tests with explicit local-IP direction setup (rotation/oversized/push-active, missing file, ambiguous DNS drop, empty path).
- `aegis-agent/internal/agent/agent.go`, `flow.go`, `flow_linux.go`, `flow_other.go`, `flow_windows.go`, `flow_linux_test.go`: replace offset-only resolver scanner with `flowDNSState` + `pollFlows`; `resolverLogPath` is Linux `/var/log/dnsmasq.log` and empty on Windows/other; live resolver test uses a temp path.
- `aegis-agent/internal/agent/agent.go`: heartbeat fields for DNS correlation/ambiguity, source health/reason/fallback and counters; existing profile queue/local-IP/transit/resolver polling wiring.
- `aegis-agent/internal/flow/fuzz_test.go` (new, `be3195f`): bounded fuzz targets for conntrack parsing, TCP tables, DNS/resolver parsing and flow-record validation with benign valid and malformed seeds; 3 s per target at `-parallel=2` on the closure HEAD, no failure corpus.
- Tests: `flow_test.go`, `flow_quality_test.go`, `flow_load_test.go`, `flow_limits_test.go` (new: sampler rate/rollover/64/backward/concurrency, sampled-out DNS, limits/duplicates/invalid/expiry/LRU, snapshot boundary, post-close canonical cap/prune, unique enrichment, concurrent sampling+invalid+Tick), `tcptable_limits_test.go` (new: huge/truncated count bounds), `source_linux_test.go` (new `TestLinuxSourceStopReleasesWorkers` for AF_PACKET/conntrack stop/restart, marker and fd checks), `source_linux_cost_test.go` (opt-in Linux live low-load cost probe: real proc poll, AF_PACKET capture, conntrack events/updates/5 s refresh/closes, acct=0/1, health/drop/sampling/flow counts), `source_windows_test.go` (live UDP owner-table probe and live TCP table poll benchmark), `etw_test.go` (non-privileged tests for all 8 data event IDs, loopback, 21 invalid cases, table merge/expiry/no counters, malformed stream lines, EOF/pipe error, short-socket timeout), `internal/agent/flow_linux_test.go` (primary DNS live test).
- This lane document only; no shared docs (`flow-capture.md` untouched), Brain, Frontend, schema, `feat/sensors`, WS-S `aegis_etw.c`/guard ETW or WS-G agent transport edits.
