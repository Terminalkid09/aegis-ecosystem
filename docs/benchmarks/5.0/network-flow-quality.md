# NETWORK_FLOW quality investigation (5.0 Wave 3)

Lane: `NETWORK_FLOW` end-to-end producer and event boundary.
Worktree: `.tmp/network-flow-wt`, branch `feat/network-flow`, base `8613137`.
Ownership: agent flow producer/transport/event mapping/flow tests and this lane document.
Not changed: Brain/detection, Frontend, shared schema/API, non-flow sensors, shared docs, or the live stack `127.0.0.1:13000`.

## 1. Gate verdict

| Gate | Verdict | Evidence |
|---|---|---|
| G0 isolated worktree/branch and ownership respected | PASS | Branch `feat/network-flow` from `8613137`; only `aegis-agent/internal/{flow,agent}` and this new lane doc changed; no Brain/UI/shared contract edits. |
| G1 event contract and honest absences | PASS | `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` (includes NETWORK_FLOW linux/windows/netflow validates); `TestEventJSONHonestAbsences` proves counters/owner are omitted, not zeroed. |
| G2 semantics, lifecycle, DNS logic, concurrency | PASS | `go test -count=1 ./internal/flow/... ./internal/agent/... ./internal/event/...` ok; `go test -race -count=1 ./internal/flow/...` ok; `go vet` exit 0 for host and `GOOS=linux GOARCH=amd64`. |
| G3 Linux live conntrack counters and close lifecycle | PASS (with prerequisites) | Isolated privileged container (`aegis-w3-aegis-brain:latest`, disposable netns, iptables installed to register conntrack hooks, `nf_conntrack_acct=1`): `TestLinuxConntrackLiveLoopback` PASS 8.72s: loopback 512 B + refresh, closed promptly after FIN, counters `bytes>512`, `packets>=4`, no duplicate after destroy. |
| G4 Linux default kernels with `nf_conntrack_acct=0` counters | BLOCKED (kernel default) | Live confirmed default `nf_conntrack_acct=0`: ctnetlink dump/event attrs carry no `CTA_COUNTERS_ORIG/REPLY`; events never carry counters even with `acct=1`. Counters therefore stay absent on wire; not a parser failure. |
| G5 Linux proc and AF_PACKET live paths | PASS per component | Container live tests all three PASS (privileged); unprivileged-caps container: proc PASS, AF_PACKET PASS, conntrack test SKIP (`nf_conntrack_acct is not enabled`). WSL Ubuntu proc loopback PASS. |
| G6 Windows live TCP table and owner resolution | PASS on this Windows host | `TestWindowsTCPTableSeesLiveConnection` PASS 3.01s (loopback held TCP): tuple and state established; `OwnerPID > 0` and `OwnerProcess` non-empty resolved with `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageName`. |
| G7 Windows field parity (counters, UDP, IPv6, ETW push) | BLOCKED | Active Windows flow source is the IPv4 TCP owner table poll only (`flow_sensor=proc`): no counters, no UDP, no IPv6; ETW only enriches an existing tuple owner, it does not produce flow tuples. No live ETW flow test. |
| G8 DNS quality | PASS unit / BLOCKED live | Unit tests cover strict client key, 120 s window, no consumption by DNS traffic, pending cap 4096, 50 qnames/s ceiling, orphan/sampled counters, resolver log parser; router resolver-log poll now runs while a push source is active. No live DNS capture test; Linux conntrack-primary path does not start AF_PACKET, so endpoint UDP/53 inline DNS is inactive there; Windows has no DNS source; no live router/OpenWrt test. |
| G9 Linux router/OpenWrt transit and resolver-log path | BLOCKED | Router profile (`transit` direction, resolver log polling) is compile-checked and unit-tested only; no router hardware/OpenWrt live run. |
| G10 load, memory, backpressure | PASS synthetic / BLOCKED live capacity | Synthetic measurements below; no production/live throughput or Linux CPU budget measured; full-table eviction is O(n). |
| G11 agent -> Brain -> Frontend live ingest | BLOCKED (out of lane / not run) | Serialized JSON validated against contract and Go event tests; no isolated full-stack agent->Brain->UI run was performed; Brain/UI were read-only and retain the handoff items below. |

## 2. Reported symptoms: cause, evidence, disposition

| Symptom in live data | Root cause found | Disposition |
|---|---|---|
| Missing flows / conntrack produced almost nothing | ctnetlink parser used wrong message type IDs (`NEW=1` instead of 0; destroy=3 instead of DELETE=2), read root `CTA_TUPLE_IP` where `CTA_TUPLE_ORIG` is required, did not walk nested tuple IP/proto levels, did not mask `NLA_F_NESTED`/`NLA_F_NET_BYTEORDER` (`0x3fff`), and rejected valid messages. | Fixed in `flow/conntrack.go` against kernel UAPI/headers and verified against real ctnetlink bytes in a privileged isolated netns. |
| Flows with 0/0 counters or wrong counters | ctnetlink counters were read from `CTA_NAT_SRC`/`CTA_TIMEOUT` IDs 6/7 instead of `CTA_COUNTERS_ORIG/REPLY` 9/10, in host byte order instead of big-endian u64, and only one leg. Kernel event notifications never include counters; dumps do only with `nf_conntrack_acct=1`. /proc/net/tcp and Windows owner table have no counters. | Fixed IDs/endianness/nesting and sum orig+reply; initial dump + refresh every 5 s; zero counters omitted on wire. Default-kernel no-acct and Windows table remain genuinely unknown (omitted, not zero). |
| `tcp closed` on short/lingering flows and duplicates | Parser lacked TCP protoinfo state; `IPS_CONFIRMED` wrongly `0x2` (`IPS_SEEN_REPLY` is bit 1, `IPS_CONFIRMED` bit 3); a single FIN closed AF_PACKET flows; conntrack destroy could re-emit; TIME_WAIT rows were not distinguished from live entries. | TCP state parsed from `CTA_PROTOINFO(4)->CTA_PROTOINFO_TCP(1)->CTA_PROTOINFO_TCP_STATE(1)`; TIME_WAIT/CLOSE close an existing entry only (`closeOnly`), delete closes without duplicate; AF_PACKET FIN closes only when both directions saw FIN, RST immediate, post-close 5 s suppression bypassed by SYN; startup/refresh dump TIME_WAIT rows ignored instead of creating zero-counter closed flows. |
| Flow shown as loopback/probing | Loopback traffic is real local traffic and appears twice on `lo`; old AF_PACKET skipped `PACKET_OUTGOING` only partially and bound a single interface; direction was guessed as inbound/outbound without a local-IP set; the contract has no `local` direction. | AF_PACKET binds all interfaces and skips outgoing loopback copy; direction derived from discovered local IPs: loopback or both/neither local -> `unknown`; only router profile classifies non-local/non-local as `transit`; local IP set refreshes every ~30 s. Loops remain visible with honest `direction=unknown` and are not mislabeled. |
| `unknown process` | Windows owner table exposed PID only; Linux conntrack/AF_PACKET/proc expose no owner PID. Windows ETW enrichment only fills a tuple by destination; old code did not resolve PID to a name from the table. | Windows table resolves executable basename per unique PID per poll (`owner_process`) and keeps `pid`; failure/exit race leaves owner absent. Linux owner absence is a source limit and stays omitted. Windows live test proves PID+name for a real loopback connection. |
| Missing/incorrect DNS | Resolver-log polling only ran when no push source started (`pollFlowsOnce`), so router DNS was lost when conntrack/AF_PACKET was active. Correlation lacked caps/gating; unrelated flows could consume names. | Resolver log is polled every 5 s regardless of push source on Linux (no-op stubs on Windows/other); DNS consumed only on new outbound non-DNS flows, strict client key, 120 s window, FIFO queue, cap 4096, 50 qnames/s ceiling, sampled/orphan counters. Live limitations and correlation ambiguity remain documented in §6. |
| Timestamps looked like creation time | Events used first-seen time; long-lived periodic updates and final close shared FlowID with stale timestamp. | `timestamp` is now close/expire/emit time (`seenAt`, firstSeen only as fallback); `flow_id` remains hash of start 5-tuple so periodic updates/final close correlate but need timestamp-aware dedupe. |

## 3. Platform x field matrix

Labels: PASS-live = exercised against real OS/kernel in this lane; PASS-unit = deterministic unit test only; N/A-absent = source cannot supply and field is omitted, never zero/empty owner invented; BLOCKED = path unavailable/unverified.

| Platform / source | 5-tuple + proto | Direction | State / close | Bytes + packets | PID / owner_process | DNS qname | Prerequisites | Tests | Limits |
|---|---|---|---|---|---|---|---|---|---|
| Linux conntrack netlink (endpoint/server) | IPv4+IPv6 TCP/UDP/ICMP from orig tuple; PASS-live | Local-IP classification; loopback `unknown`; PASS-live | NEW/ESTABLISHED from status; TIME_WAIT/CLOSE/delete -> closed; PASS-live | Orig+reply sum from dump; absent if `nf_conntrack_acct=0` or before first 5 s refresh; PASS-live with acct=1 | N/A-absent (netlink has no owner) | N/A from conntrack; only resolver log on Linux if readable | root/CAP_NET_ADMIN; ctnetlink socket; conntrack hooks loaded (iptables/nft rule); `nf_conntrack_acct=1` for counters | unit fixtures + real kernel bytes; privileged container PASS 8.72s | Events omit counters; short flows may close before refresh; hooks absent -> no events even though bind succeeds; periodic full dump cost unmeasured |
| Linux AF_PACKET fallback | IPv4 TCP/UDP/ICMP only (EtherType 0x0800; no IPv6/VLAN in parser); PASS-live | Local-IP set; loopback `unknown`; external `outbound`; PASS-live | SYN/new, SYN+ACK/established, FIN both ways, RST immediate; PASS-unit + live UDP; FIN lifecycle unit | Per-packet deltas, both directions summed (IP bytes, not Ethernet); PASS-live loopback once (1028 B) and external once (228 B) | N/A-absent | Inline UDP/53 question parser (AF_PACKET fallback only); PASS-unit, no live DNS test | root/CAP_NET_RAW; binds all interfaces | live unit + container PASS | No BPF filter implemented (all packets copied to userspace -> CPU risk on busy hosts); not started when conntrack socket starts; no live DNS correlation |
| Linux proc/nf_conntrack fallback | `/proc/net/nf_conntrack` else `/proc/net/tcp,tcp6,udp,udp6`; IPv4+IPv6; PASS-live loopback `/proc/net/tcp` | Listener-port orientation; both loopback -> `unknown`; PASS-live | ESTABLISHED/NEW; dead/LISTEN skip; close after 2 missing 5 s snapshots; PASS-unit + live | `/proc/net/nf_conntrack` only, both legs; `/proc/net/tcp*` produces absent counters; PASS-unit + live absent | N/A-absent | N/A | readable `/proc/net/{tcp,udp}*`; nf_conntrack file root-readable | WSL + container live PASS 0.03s | 5 s poll can miss short flows; no owner/counters on proc net files |
| Linux router profile (OpenWrt) | Same sources; transit tuple support | `transit` only when both endpoints non-local; resolver-log polling; PASS-unit | Same as source | Same as source | N/A-absent | dnsmasq query log `/var/log/dnsmasq.log` (client + qname) parsed; poll now runs with push active; PASS-unit | resolver log readable | compile/vet/unit only | BLOCKED: no router/OpenWrt live test; resolver-log rotation fix from `feat/sensors` (`37b33e8`) is not in this base; no answer-IP correlation |
| Windows TCP owner table (`flow_sensor=proc`) | IPv4 TCP only; listener-port orientation; PASS-live loopback | Loopback both -> `unknown`; listener ports inbound, else outbound; PASS-unit + live | SYN states new, ESTABLISHED/closing established; dead/LISTEN/TIME_WAIT/CLOSED/DELETE_TCB skipped; snapshot disappearance closes after 2 polls; PASS-unit + live established | N/A-absent (table has no counters) | PID from table + executable basename resolved in poll; PASS-live non-empty both | N/A-absent | normal user; no ETW elevation needed for this path | unit + Windows host live PASS 3.01s | IPv4 TCP only; no counters/UDP/IPv6; short flows between 5 s polls missed; process exit race can leave owner absent while PID present |
| Windows ETW kernel-network | design says primary | — | — | — | existing tuple enrichment by remote host:port on CONNECTION_ESTABLISHED only | — | elevated ETW helper | BLOCKED: no flow tuple producer integration/live test in this lane | `flow-capture.md` describes ETW primary + counters; current agent starts no ETW flow source, so parity gap |
| Other OS (`source_other.go`) | no source (declared) | — | — | — | — | — | — | compile only | Not covered by this investigation. |

Provenance/confidence:
- 5-tuple/proto: high (kernel source or packet header).
- Counters: high when present (conntrack dump acct=1 or AF_PACKET per-packet); unknown when absent (default conntrack acct=0, pre-refresh close, proc files, Windows owner table). Never turn absent into 0.
- Owner: Windows PID high, name high for live process / unknown after exit race; Linux always unknown.
- DNS: heuristic correlation (client IP + FIFO within 120 s, no resolver answer IP); confidence medium; never proof of which domain a specific connection used, and qname attaches only on new outbound non-DNS flow creation.
- State: TCP conntrack/time-wait/delete and AF_PACKET FIN/RST observed; UDP/ICMP are presence/timeout based; Windows proc snapshot presence-based.
- Direction: high for non-loopback non-local vs local; `unknown` for loopback/ambiguous/missing local IP set, by contract.

## 4. Semantics at the event boundary

- `flow_bytes`/`flow_packets`: sum of both directions observed by the source. Present only if > 0; absent (not 0) when the source cannot observe them. AF_PACKET counts IP length (header + payload), not Ethernet framing.
- `direction`: `inbound` / `outbound` / `transit` (router profile only) / `unknown`. Loopback and non-classifiable flows are `unknown`; contract has no `local`.
- `flow_state`: `new`, `established`, `closed`, `expired`; TCP FIN closes AF_PACKET only after both directions saw FIN; conntrack closes at TIME_WAIT/CLOSE/delete. Eviction emits `expired` with `flow_truncated=true`.
- `timestamp`: close/expire/emit observation time. `flow_id`: stable hash of start 5-tuple; periodic updates (every 300 s, or +1 MiB / +100k packets) and final close reuse it with a newer timestamp.
- `flow_sensor`: `conntrack` / `af_packet` / `proc` / `etw` / `unknown`; degradation visible per event and in heartbeat.
- Sampling: `sampling: "sampled:1-in-N"` on flows admitted while the new-flow sampler was active; heartbeat adds `flow_sample_factor`, `flow_bad_record`, `flow_dns_orphan`, `flow_dns_sampled`; dropped queue count stays `flow_dropped`.
- Ownership/backpressure: per-profile table caps `CapRouter=2048`, `CapEndpoint=4096`, `CapServer=10000`; rates `RateRouter=200`, `RateEndpoint=1000`, `RateServer=2000`; queue depths router 1024 / endpoint 4096 / server 8192; full queue counted drop.

## 5. Commands and observed evidence

All commands from `.tmp/network-flow-wt` unless noted.

```
cd aegis-agent
go test -count=1 ./internal/flow/... ./internal/agent/... ./internal/event/...
# ok flow 3.513s, agent 1.585s, event 0.399s
go test -race -count=1 ./internal/flow/...
# ok flow 6.016s
go test -count=1 -v -run TestWindowsTCPTableSeesLiveConnection ./internal/flow/
# PASS 3.01s (Windows host, loopback TCP, OwnerPID > 0, OwnerProcess non-empty)
go vet ./internal/flow/... ./internal/agent/... ./internal/event/...
# exit 0
GOOS=linux GOARCH=amd64 go vet ./internal/flow/... ./internal/agent/... ./internal/event/...
# exit 0
```

Contract validator:

```
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS (NETWORK_FLOW linux/windows/netflow validates; invalid direction/field rejected)
git diff --check
# exit 0
```

Linux live tests (isolated disposable container, no live stack touched):

```
cd aegis-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o ../../../.tmp/nf-test/flow.test ./internal/flow
cd ../../..
MSYS2_ARG_CONV_EXCL='*' docker run --rm --user 0:0 --name nf-live-flow-test --privileged \
  -v "$(cd .tmp/nf-test && pwd -W):/nf:ro" --entrypoint /bin/bash \
  aegis-w3-aegis-brain:latest /nf/run_live.sh
# script sets nf_conntrack_acct=1, nf_conntrack_tcp_timeout_time_wait=1, installs iptables in the container netns, runs:
#   TestLinuxProcNetLiveLoopback       PASS 0.03s
#   TestLinuxConntrackLiveLoopback     PASS 8.72s
#   TestLinuxAFPacketLiveAllInterfaces PASS 0.16s
```

Unprivileged caps variant (`--cap-add NET_ADMIN --cap-add NET_RAW`, no `--privileged`): proc PASS, AF_PACKET PASS, conntrack SKIP because `nf_conntrack_acct` is not enabled and sysctl is read-only. WSL Ubuntu cross-compiled `/tmp/flow.test -test.run TestLinuxProcNetLiveLoopback` PASS. Default container before enabling sysctl: conntrack dump/event notifications had no counter attributes and dump lacked counters; after hooks+acct=1 dump carried attrs `1,2,3,8,12,11,7,4,9,10` and nested counters parsed 7 packets/892 bytes in the debug probe; event update notifications carried no counter attrs.

Load/memory (Windows host, synthetic tuples, Go 1.x, Intel Core Ultra 9 285H):

```
go test -count=1 -v -run TestTableCapEvictionLoad ./internal/flow/
# PASS (CapEndpoint 4096 + 500 -> active 4096, 500 evicted, all emitted expired+truncated)
go test -count=1 -v -run TestTableSamplingLoad ./internal/flow/
# synthetic 20000 new tuples in 11.8762ms: admitted=3125 sampled=16875 evicted=0 factor=32 rate=1684040 records/s
# (earlier run: 15.749ms, 1.27M records/s; variance noted)
go test -count=1 -v -run TestFlowTableMemoryFootprint ./internal/flow/
# retained heap delta for 4096 active flows: 1946688 bytes (475.3 bytes/flow, synthetic)
go test -run '^$' -bench 'BenchmarkTableObserve(New|Update)$' -benchtime=200ms -benchmem ./internal/flow/
# BenchmarkTableObserveNew-16    195264   163329 ns/op   1880 B/op   13 allocs/op
# BenchmarkTableObserveUpdate-16  929079      348.1 ns/op  120 B/op    7 allocs/op
```

Interpretation and unmeasured items:
- The synthetic sampler test does not prove 1000 admitted new flows/s on real traffic; it shows the token-bucket gate admits ~1000/s, reports factor 32 on a 20k burst, and drops nothing silently (all 20k accounted as admitted or sampled).
- `BenchmarkTableObserveNew` runs at a full endpoint table, so eviction scans entries O(n): ~163 us/op on this host. At 1000 admitted new flows/s that is ~16% of one core; at server cap 10000 the scan cost is higher and unmeasured. Live Linux CPU/memory budget under real traffic is unmeasured.
- Table memory excludes conntrack dump buffers, batch queue, resolver pending DNS, and Go runtime overhead beyond the synthetic measurement.

## 6. Limits and follow-ups (not hidden)

1. Counters require `nf_conntrack_acct=1` on host kernels; default is 0. Conntrack event notifications omit counters even when accounting is on; only the 5 s dump fills them, so flows closing before a refresh can legitimately have no counters.
2. Conntrack socket bind succeeds in a container/netns without conntrack hooks; if no iptables/nft conntrack rule exists, no ctnetlink events arrive while `flow_sensor=conntrack` is advertised. No automatic liveness fallback is implemented.
3. Linux conntrack primary does not start AF_PACKET, so inline UDP/53 DNS is only captured on the AF_PACKET fallback (non-root/no NETLINK) unless a readable resolver log exists. Endpoint DNS live path is BLOCKED.
4. DNS is heuristic: client IP + FIFO within 120 s, no answer IP; concurrent queries from one client can misattribute a qname to the next new outbound flow. Pending cap and 50/s ceiling can sample/drop names (counted).
5. AF_PACKET has no BPF filter and parses IPv4 only; all packets enter userspace. Do not use it on high-throughput links without a filter. Windows ETW flow tuple production is not integrated; only TCP owner table polling is active, IPv4 only, no counters/UDP/IPv6.
6. Windows owner lookup can fail if the process exits between table read and query; PID stays present, `owner_process` is omitted. Linux sources do not provide owner PID/name.
7. Existing `flow_linux.go` resolver-log rotation logic is the base version; `feat/sensors` commit `37b33e8` fixes inode binding but is not part of this branch. Shared `docs/benchmarks/5.0/flow-capture.md` still claims Windows ETW primary/AF_PACKET BPF/answer-IP DNS; the shared-doc owner should align it.
8. Full agent->Brain->Frontend ingest was not run; Brain/UI are unchanged and the UI displays unknown counters wrongly today (handoff below).

## 7. Handoff: payload examples and consumer/UI proposals

All examples below are actual serialized `event.Event` JSON from `TestEventJSONHonestAbsences` (identity/timestamp are synthetic test values).

1) Linux conntrack closed with counters, no owner fields, DNS correlated:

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

Sampled event: same payload plus `"sampling":"sampled:1-in-32"` (field name `sampling`, string; already in frozen agent event and Brain schema).

Proposals (not implemented here; require Frontend/Brain ownership):
- **Frontend `isZeroTraffic` bug**: `frontend/src/lib/policyDisplay.ts:17-19` uses `(flow.flow_bytes ?? 0) === 0 && (flow.flow_packets ?? 0) === 0`. Missing/null counters mean *unknown*, not zero, so `policyShared.tsx:500,514` shows badge `zero traffic` and the `zeroOnly` filter (`policyDisplay.ts:84`) includes flows whose counters were never observed (examples 2 and 3). Proposal: require both fields to be actual numbers equal to 0 (`typeof flow.flow_bytes === 'number' && typeof flow.flow_packets === 'number' && flow.flow_bytes === 0 && flow.flow_packets === 0`), or show a distinct `unknown traffic` state; keep `formatFlowBytes` returning `unknown` and optionally show `/ unknown pkts`. Impact: removes false zero-traffic labels on Windows and proc-fallback flows; no payload/schema change.
- **Timestamp/FlowID semantics**: `flow_id` is stable across periodic updates and final close; `timestamp` is emission/close/expire time (example 1 uses close time). Brain `flow_detections` identity includes timestamp (inspected); API `flow_records` persists each report as a row. Consumers must key/dedupe on `(agent_id, flow_id, timestamp, flow_state)`, not `flow_id` alone, and order by `timestamp`. Confirm UI row key (`policyShared.tsx:502`) already includes timestamp.
- **Loopback/direction**: `direction=unknown` on loopback is intentional; UI already badges loopback via IP addresses. Do not coerce `unknown` to outbound/inbound in Brain/UI; treat loopback as local traffic.
- **Owner absence**: only Windows proc currently supplies `pid`/`owner_process`; Linux sources and Windows lookup races omit both/name. Keep rendering missing owner as unknown/blank, never `"unknown process"` fabricated or PID-derived guesses. Brain schema already optional (`common.py:194`).
- **Counters**: treat absent `flow_bytes`/`flow_packets` as unmeasured; do not chart them as zero. Bidirectional-sum semantics (orig+reply) are intentional and match across conntrack/proc nf_conntrack/AF_PACKET; document this where charts compare flow bytes with interface counters. Windows owner-table events will always lack counters until an ETW flow source is integrated.
- **DNS confidence**: display `dns_qname` as correlated hint; avoid using it for enforcement attribution when multiple queries share a client/time window. Linux conntrack-primary and Windows endpoints generally have no qname; router resolver log now works with conntrack active only on Linux and requires `/var/log/dnsmasq.log` readability.
- **Shared doc/rotation conflict**: shared `docs/benchmarks/5.0/flow-capture.md` needs owner update for ETW/AF_PACKET-BPF discrepancies; integration owner should reconcile resolver-log rotation fix `37b33e8` (`feat/sensors`) with this branch's unconditional resolver polling in `agent/flow.go` / `flow_linux.go`.

## 8. Files changed in this lane

- `aegis-agent/internal/flow/conntrack.go`: corrected ctnetlink parser (IDs, nesting flags, status bits, protoinfo TCP state, IPv6, orig+reply counters, delete/dump closeOnly).
- `aegis-agent/internal/flow/flow.go`: direction, FIN both-way/RST/suppression, DNS gating/caps/sampling, sampling metadata, periodic/timestamp semantics, closeOnly, stats, both-leg enrichment, ICMP protocol mapping.
- `aegis-agent/internal/flow/localips.go` (new): local IP discovery/canonicalization/direction helpers.
- `aegis-agent/internal/flow/packet.go`: SYN/FIN/RST flags.
- `aegis-agent/internal/flow/proc.go`, `proc_source.go`: nf_conntrack both legs/state skip, IPv4+IPv6 `/proc/net` parsing, dead-state skip, listener orientation.
- `aegis-agent/internal/flow/source_linux.go`: conntrack binding/groups/buffer/refresh dump; AF_PACKET all interfaces, loopback outgoing skip, buffer; source order.
- `aegis-agent/internal/flow/tcptable.go`, `source_windows.go`: owner-table orientation/state skip; Windows PID->basename resolution.
- `aegis-agent/internal/agent/flow.go`, `flow_linux.go`, `flow_windows.go`, `flow_other.go`, `agent.go`: profile queue sizes, local IP/transit wiring, periodic local-IP refresh, resolver-log polling independent of push source, new heartbeat stats.
- Tests: `flow_test.go`, `flow_quality_test.go` (new), `flow_load_test.go` (new), `source_linux_test.go` (new), `source_windows_test.go`.
- This lane document only; no shared docs, Brain, Frontend, schema, or non-flow sensor edits.
