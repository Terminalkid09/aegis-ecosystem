# Flow capture — current producer, limits and evidence (WS-R)

Updated: **2026-12-30** on `5.0/par-agents-network`, base
`7383012b03d2890a0c34bf481402e1e21ed5d8aa` (worktree
`aegis-wt-agents-network`). This file describes the code that is in this tree,
not the older `feat/sensors` snapshot. The previous "It is **not merged**"
statement and the `feat/sensors` limits are superseded: the conntrack IPv4/IPv6
producer, AF_PACKET BPF filter, Windows ETW wiring, close-time timestamps,
ambiguous-DNS drop, 50 qnames/s gate, IPv6/proc6 fallback, resolver polling
with a push source active, and live flow tests are present in this tree.
Unimplemented points stay marked as limits, not claimed as shipped.

The single agent `NETWORK_FLOW` producer is `aegis-agent/internal/flow/`; the
Brain-side NetFlow/IPFIX collector (WS-NF) is still not implemented and is not
a second agent producer.

Follow-up on the same branch, 2026-12-29: Linux `/proc` socket owners,
configurable resolver log, close-to-API latency measurement, near-real-time
open/update snapshots and the opt-in bounded continuous pcap ring are
implemented and verified (sections 4, 5, 8, 9 and the decision record in
section 10).

Follow-up 2026-12-30: this branch now also verifies live on-demand capture
upload, on-demand upload of the newest local ring segment to Brain/UI with
audit (local ring file kept, no automatic upload), flow source fields exposed
and persisted in agent capabilities, Linux AF_PACKET/proc fallback live tests,
elevated Windows ETW helper capture + mapper test, the R6 load probe, and the
ring consumption benchmark; see sections 5, 6, 8, 9 and 10.

## 1. Sources per OS — current implementation

`flow.StartSources` runs from `Agent.runFlowLoop`. Linux tries push sources in
design order and then the `/proc` poller; Windows uses the ETW callback when
the guard supervisor is running and otherwise the 5 s TCP owner-table poll;
other OSes declare an unavailable proc source.

| Platform | Source actually implemented | Counters and state | Owner / direction | Current limits |
|---|---|---|---|---|
| Linux — conntrack netlink (primary) | `AF_NETLINK`/`NETLINK_NETFILTER`, groups `0xFF`; initial handshake dump (2 s bound), then 5 s refresh dumps; ctnetlink new/update/destroy events. IPv4 and IPv6 tuple attributes, original and reply counters. | Original+reply byte/packet counters when `nf_conntrack_acct=1` (`conntrack_dump_refresh`); with accounting off, counters report `unavailable_acct_off`. TCP state mapped from conntrack status/protoinfo; destroy/close status emits `closed`. | No owner (unknown, absent). Direction derived from the host local-IP set refreshed every 30 s: loopback `unknown`; local→remote `outbound`; remote→local `inbound`; both non-local `transit` only on the router profile. | Needs `CAP_NET_ADMIN`/root for the socket (and `nf_conntrack`). Health loop checks `/proc/net/dev` packet growth versus observed records: two 5 s intervals with traffic and no records degrade the source (`conntrack_no_events_with_traffic`); the runtime fallback switches to `/proc` tagged `proc` and keeps `flow_source_health=degraded`. |
| Linux — AF_PACKET (fallback) | Raw `AF_PACKET` socket bound to all interfaces (`Ifindex 0`); classic BPF filter accepts IPv4 TCP/UDP/ICMP with or without one 802.1Q tag, drops ARP/IPv6/other traffic. Filter attach is best-effort: a kernel that refuses `SO_ATTACH_FILTER` keeps userspace frame parsing, which still rejects non-IPv4. Outgoing loopback copies (`PACKET_OUTGOING` on a loopback interface) are skipped to avoid double counters/DNS. | Incremental per-frame byte/packet counts (`Incremental=true`). TCP FIN is half-closed (closes only after FIN in both directions or any RST); UDP/ICMP use table idle timeouts. `ENOBUFS` increments `flow_source_dropped`. | No owner. Direction is classified by the table local-IP set (loopback `unknown`, never guessed). | IPv4 only (IPv6 frames are rejected by the filter/parser; IPv6 is covered by conntrack/proc, not AF_PACKET). Started at startup only when conntrack cannot start (conntrack runtime degradation goes to `/proc`); needs `CAP_NET_RAW`. A receive error degrades the source (`af_packet_recv_error`) and falls back to `/proc`. Inline UDP/53 question parsing runs only while AF_PACKET is the active source. |
| Linux — `/proc` poll (fallback) | 5 s poller when no push source started, or after conntrack/AF_PACKET runtime degradation: `/proc/net/nf_conntrack` first, then `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`. | No byte/packet counters. TCP state mapped to `new`/`established`; listeners, TIME_WAIT, CLOSE and unknown states are skipped. Entries missing for two snapshots close as `closed`. | Owner resolved every 2 s by a bounded `/proc/net/{tcp,tcp6,udp,udp6}` socket-inode + `/proc/<pid>/fd` scan (`EnrichOwners`, direct tuple first, reverse tuple second; existing conflicting identities are never replaced; walk bounded to 4 096 PIDs / 65 536 fds; permission errors leave owner unknown). TCP orientation uses a listener-port heuristic; loopback is `unknown`; other rows `outbound`/`inbound` from the local-table orientation. | Polling can miss short flows between snapshots. Owner lookup is best effort: another user's fds may be unreadable and a socket with no matching `/proc` row stays unknown. Source status is `degraded` with `flow_source_fallback=proc` and a specific reason (`push_sources_unavailable`, `conntrack_no_events_with_traffic`, `af_packet_recv_error`, …), so a degraded fallback is not shown as a healthy primary. |
| Linux — resolver log (DNS qname) | Independent 5 s tailer of the configured `resolver_log` (`AEGIS_RESOLVER_LOG`), default `/var/log/dnsmasq.log` on Linux and empty on other OSes; `off`, `none` or `disabled` disables it; also active while conntrack/AF_PACKET runs. Only dnsmasq-shaped `query[...] <qname> from <clientIP>` lines are parsed. | Cursor is inode-bound; replacement/rotation/truncation resets offset; partial trailing lines wait for newline; lines over 64 KiB are skipped and logged at debug (not exported as a counter). | Client-IP correlation only (no answer-IP check); Linux `/proc` owner enrichment resolves the client process in the live E2E. | Parser is dnsmasq-shaped; Unbound log lines are not parsed. Pending names are capped at 4 096 globally, sampled above 50 qnames/s, expire after 120 s and are counted; multiple pending names for one client are dropped as ambiguous and counted instead of guessing FIFO. |
| Windows — ETW `Kernel-Network` (primary when the helper is running) | Guard ETW helper `aegis-etw.exe` (`internal/guard/etw`) requests `Microsoft-Windows-Kernel-Network` keyword `0x30` (IPv4 `0x10` + IPv6 `0x20`) and emits JSONL `NETWORK_DATA` lines: TCP IDs `10/11` (v4 send/recv), `26/27` (v6 send/recv); UDP IDs `42/43` (v4), `58/59` (v6). The agent wires `handleETWNetworkData` → `flow.ETWLineConsumer` → table. | No close state and no counters: `size`, `seqnum`, `connid` are decoded but deliberately not mapped to `flow_bytes`/`flow_packets`; those fields stay absent/unknown. Flows expire honestly on TCP 300 s / UDP 60 s idle timeouts (`expired`), with periodic updates when established. | `pid` from the ETW event; `owner_process` is added by the guard `CONNECTION_ESTABLISHED` enrichment by destination host/port when it matches a live entry. TCP receive events are swapped into canonical sender→receiver order; direction is host-relative `inbound`/`outbound`, loopback `unknown`. | Helper requires an elevated token; a filtered-admin host gets exit 2. Without the helper the agent sets `flow_sensor=proc`, `flow_source_health=degraded`, `flow_source_reason=etw_*` and falls back to the TCP owner-table poll. Elevated helper capture on 2026-12-30 mapped all eight Kernel-Network data IDs and passed the opt-in `AEGIS_ETW_LIVE_FILE` consumer test (1 905 NETWORK_DATA lines). On 2026-12-31 a disposable elevated Windows VM ran the full 5.0.0 agent in `sensor` profile with the TCP owner-table fallback (`flow_sensor=proc`, ETW helper absent); see the TCP owner-table row for closed-flow evidence. Full-agent E2E with the ETW helper active was not run. |
| Windows — TCP owner-table poll (fallback) | 5 s `GetExtendedTcpTable(AF_INET and AF_INET6, TCP_TABLE_OWNER_PID_ALL)`; IPv4 and IPv6 TCP rows only. Skipped while ETW is actually running to avoid duplicate records. | No byte/packet counters (omitted on the wire, unknown). LISTEN/TIME_WAIT/CLOSED/DELETE_TCB rows and unknown states are skipped; SYN_SENT/SYN_RCVD are `new`, established/closing states are `established`; missing entries close after two snapshots. | `pid` + executable basename resolved per snapshot (`owner_process`); exiting process stays unknown. Inbound accepted leg vs outbound uses the local listener-port heuristic; loopback `unknown`. | UDP is not claimed: the Windows UDP owner table has only local bound endpoints, no remote address/state/counters, so it cannot form a 5-tuple. No resolver log. Live on 2026-12-31 (disposable elevated Windows VM, agent 5.0.0): `TestWindowsTCPTableSeesLiveConnection` and `TestWindowsUDPOwnerTableHasNoRemoteEndpoint/{ipv4,ipv6}` PASS; the enrolled agent (`flow_sensor=proc`, `flow_source_health=ok`) emitted a closed outbound `powershell.exe` TCP flow `10.0.2.15:49910 -> 10.0.2.2:18124` (`flow_state=closed`, `flow_sensor=proc`) read back from Postgres and `GET /api/v1/flows?hours=1&limit=500&offset=0` (evidence `raw/win-r8-live-20261231/`). No byte/packet counters exist in this source; loopback flows were emitted as `established` updates but no loopback `closed` row was observed in that run. |
| Other OS | `StartSourcesWithOptions` sets `sensor=proc`, `flow_source_health=degraded`, reason `unsupported_platform`, returns `started=false`; poll is a no-op. | No records. | — | Declared degradation, never a silent zero. |

Local-IP discovery and direction classification apply to every source:
`Table.SetLocalIPs(flow.DiscoverLocalIPs())` at startup and every 30 s; loopback
is always `unknown`; `transit` is enabled only for the router profile (both
endpoints non-local). Event records never carry packet payloads.

## 2. ETW / AF_PACKET / BPF summary

| Mechanism | Where in code | Captured | Not captured / declared limit |
|---|---|---|---|
| Windows ETW `Kernel-Network` NETWORK_DATA | `aegis-ebpf/aegis_etw.c`, `internal/guard/etw`, `internal/flow/etw.go`, agent `flow.go`/`agent.go` | IPv4+IPv6 TCP+UDP send/receive 4-tuples, PID, host-relative direction; loopback `unknown`; guard connect-event owner-name enrichment. | No counters (size/seq/connid not mapped), no close event, no process name on NETWORK_DATA itself (only destination enrichment). Needs elevation; elevated helper→mapper→table capture passed on 2026-12-30 (`raw/etw-live-20261230/`), full Windows agent host E2E not executed. Unit tests cover mapping, receive swap, reject rules, stream lifecycle, and event wiring. |
| Linux AF_PACKET classic BPF | `internal/flow/source_linux.go` (`afPacketIPv4Filter`), `packet.go` | IPv4 TCP/UDP/ICMP Ethernet frames, with or without one 802.1Q tag, all interfaces; loopback outgoing copy skipped; incremental counters; FIN-both/RST close; inline UDP/53 qname only when this source is active. | IPv6 and non-IPv4 dropped; filter attach failure degrades to unfiltered userspace parsing (still IPv4 only); needs `CAP_NET_RAW`; no owner; runtime receive error falls back to `/proc`. Live component tests in disposable containers passed on 2026-12-30 (all-interface UDP + live DNS correlation; conntrack was primary in the full agent E2E). |
| Linux conntrack / `/proc` | `source_linux.go`, `conntrack.go`, `proc.go`, `proc_source.go` | IPv4+IPv6 conntrack events with original+reply counters and refresh dumps; `/proc/net/nf_conntrack` then tcp/tcp6/udp/udp6 fallback. | Owner resolved best-effort from `/proc` socket inodes for live entries; AF_PACKET and `/proc` lack counters; health/failover is in heartbeat `sensor` fields and persisted from 2026-12-30 in agent `capabilities.flow_source_*` (the nested `sensor` object is still not persisted). |

## 3. Event contract and representation

Field names are the frozen C2/EVENT_SCHEMA_V2 §4a names. No payload field
exists; the event validator and `internal/event/flow_test.go` enforce metadata
only. Real E2E flow persisted on 2026-12-29 (raw in
`docs/benchmarks/5.0/raw/flow-e2e-2026-12-29/`):

```json
{"id":1,"agent_id":"3ee2b494-161d-4da3-af52-afa1598ff748","flow_id":"eed032100ff7f70e","timestamp":"2026-12-29T16:13:22.563787+00:00","src_ip":"127.0.0.1","src_port":57476,"dst_ip":"127.0.0.1","dst_port":36805,"flow_proto":"tcp","direction":"unknown","flow_state":"closed","flow_bytes":426,"flow_packets":7,"owner_process":null,"dns_qname":null,"flow_sensor":"conntrack","flow_truncated":false,"exporter":null}
```

- `flow_id` is `sha256(proto|srcIP|srcPort|dstIP|dstPort|firstSeenUnixNano)`
  truncated to 8 bytes (16 hex chars). `timestamp` is the observation / close /
  expiry / periodic emission time (`rec.seenAt`), not first-seen time; both
  derive from the same entry, so close/expired/periodic copies keep the same
  `flow_id` anchored to the first observation.
- `direction ∈ inbound | outbound | transit | unknown`. Loopback is `unknown`
  because the contract has no `local` value.
- `owner_process` is absent/null when unobserved; `pid` is carried only when a
  source observed it (Windows ETW / TCP poll); Linux enriches `owner_process` best-effort from `/proc` socket inodes (unknown when unreadable/unmapped).
- `dns_qname` only from resolver correlation (or inline AF_PACKET UDP/53 while
  that source is active). Ambiguous multi-pending client names are dropped and
  counted, never guessed.
- `flow_truncated=true` is set on LRU eviction at table capacity; eviction emits
  `expired`. `flow_exporter` is absent for every agent-produced flow.
- Zero byte/packet counters mean "unknown/not observed" for sources without
  counters and are omitted where the schema allows; a real zero-byte observed
  flow is not claimed by counterless sources.

## 4. Table, state, sampling and DNS limits

Table caps follow the profile: router 2 048 / rate 200 / queue 1 024; sensor
mode (`-profile sensor`, mode `sensor`) 10 000 / rate 2 000 / queue 8 192;
endpoint default 4 096 / 1 000 / 4 096. The channel is bounded; when it is full
the record is counted in `flowDropped` (`flow_dropped` in the heartbeat),
logged once when the producer stops.

- Lifecycle: `new → established → closed/expired`; reverse tuples merge into one
  entry; cumulative counters take the maximum, incremental counters add.
  Timeouts: TCP 300 s, UDP 60 s, ICMP 30 s, other 60 s. Near-real-time
  snapshots are configured by `flow_open_emit_seconds` /
  `AEGIS_FLOW_OPEN_EMIT_SECONDS` (default 5 s) and `flow_update_seconds` /
  `AEGIS_FLOW_UPDATE_SECONDS` (default 30 s). An open flow emits one
  `established` snapshot after the open delay and counter updates every update
  interval, all with the same `flow_id`, before the normal closed/expired
  record. Negative/zero values through the environment disable the respective
  timer (`-1` / `0`); with the flow package zero `RealtimeOptions` the legacy
  300 s or +1 MiB / +100 000 packets rule is unchanged. ICMP follows the same
  rule.
- Full table: least-recently-active entry is evicted O(1) through the LRU list
  and emitted `expired` + `flow_truncated=true` (`flow_evicted` increments).
  Sampler: 1:N admission above the profile ceiling (factor 2 doubling up to 64,
  decreasing under ceiling), sampled-out pairs remembered to avoid re-counting
  them, `flow_sampled` + `flow_sample_factor` in heartbeat.
- Mutation: `ObserveSnapshot` closes entries missing for two poll intervals;
  post-close suppression (5 s) drops trailing ACKs after a FIN-closed flow so
  they do not open a phantom entry, while a fresh SYN is never suppressed.
- DNS: pending cap 4 096 entries global; 50 qnames/s sampler with counted
  overflow (`flow_dns_sampled`); 120 s window; orphans (`flow_dns_orphan`),
  ambiguous sets (`flow_dns_ambiguous`) and correlated names
  (`flow_dns_correlated`) are all separate heartbeat counters. Correlation
  applies only to non-DNS outbound/transit flows from the client.
- Heartbeat `sensor` exposes: `flow_sensor`, `flow_active`, `flow_emitted`,
  `flow_evicted`, `flow_sampled`, `flow_sample_factor`, `flow_bad_record`,
  `flow_dns_orphan/sampled/correlated/ambiguous`, `flow_source_health`,
  `flow_source_reason`, `flow_source_fallback`, `flow_counters`,
  `flow_source_dropped`, `flow_dropped`, optional `flow_etw_lines/mapped/
  rejected`, plus S6 budget/outbox counters. When continuous capture is
  enabled, heartbeat `capabilities` carries `capture_continuous`,
  `capture_continuous_state`, `_reason`, `_segments`, `_bytes`, `_packets` and
  `_dropped` (Brain persists capabilities). From 2026-12-30 `capabilities` also carries `flow_sensor`, `flow_source_health`, `flow_source_reason`, `flow_source_fallback`, `flow_counters` and `flow_source_dropped` (Brain persists them without a DB migration); nested `sensor` fields are
  not persisted. Prometheus
  `aegis_flow_*` series are not emitted by the agent in this tree (Brain
  mapping not verified; handoff 05).

## 5. Bounded packet capture (R5) — device path

`internal/capture` is independent from flow metadata. Two bounded paths exist.

**On-demand session capture (R5):** one pcap file per session under
`<agent home>/capture` (0700 dir / 0600 file), not a ring; `ClampConfig` caps
duration 300 s, bytes 64 MiB, packets 100 000 (defaults 60 s / 16 MiB /
20 000); retention default 7 days, clamped ≤ 30 days; watermark refusal at
filesystem use ≥ 85% or free < max(2 × byte cap, 128 MiB); refuses a second
running session (`busy`); Linux AF_PACKET tap on requested interface (default
`lo`) with no BPF filter; non-Linux tap returns unsupported. `CAPTURE_STOP`
stops; confirmed upload to Brain deletes the local file; failed uploads retry
after 30 s; `Sweep` deletes completed files after retention. Role check
(`deploy`), Brain audit rows, Brain-side storage/expiry and live capture/upload
E2E are implemented and verified on this branch on 2026-12-30; failed `CAPTURE_*` ACKs mark the session failed with `session=<id>` detail and live request/upload/download audit rows carry `source=live`.

**Opt-in continuous local ring (2026-12-29):** `capture_continuous` defaults to
false; enable with config `capture_continuous` or
`AEGIS_CAPTURE_CONTINUOUS=true`. Settings: `capture_iface` /
`AEGIS_CAPTURE_IFACE`, segment duration `capture_segment_seconds` /
`AEGIS_CAPTURE_SEGMENT_SECONDS` (default 60 s, max 300 s), segment bytes
`capture_segment_mb` / `AEGIS_CAPTURE_SEGMENT_MB` (default 16 MiB, max 64 MiB),
segment packets (default 20 000, max 100 000), total bytes `capture_total_mb` /
`AEGIS_CAPTURE_TOTAL_MB` (default 128 MiB, max 1 GiB) and retained segments
`capture_keep_segments` / `AEGIS_CAPTURE_KEEP_SEGMENTS` (default 8, max 64).
Segments rotate on duration, packets or bytes; the oldest finished segment is
pruned so count and bytes stay under both caps (including the active segment).
Files are local only: `<agent home>/capture/continuous/ring-<UTC>-<seq>.pcap`
(0700 dir / 0600 files, classic little-endian pcap magic `d4c3b2a1`), previous
managed `ring-*.pcap` files are removed at start, and nothing is uploaded
automatically. Startup refuses at filesystem use ≥ 85% or free <
max(2 × total cap, 128 MiB), reported in heartbeat as `storage_guard`; a
missing tap (non-Linux or no `CAP_NET_RAW`) reports `tap_unavailable`. Frames
are raw link-layer pcaps from the Linux AF_PACKET tap (no BPF filter, same as
on-demand capture); the ring never decodes/decrypts content and does not feed
flow metadata. Heartbeat `capabilities.capture_continuous*` exposes state,
reason, segment count, bytes, packets and drops. Brain/UI retrieval and
authorization for these local files are implemented on this branch (2026-12-30): Brain accepts `source=ring` / `iface=ring` capture requests (`duration_s=0`, `max_packets=0`), the agent handles `CAPTURE_RING_UPLOAD` (`ReadLatestSegment`, finished segment preferred with active fallback, local ring file kept, no automatic upload), and Brain/UI expose upload, download, audit (`capture.request`/`capture.upload`/`capture.download` with `source=ring`) and additive response `source`. The UI has a source selector, a RING badge and no stop control; stopping a ring session returns 409.
No Prometheus capture counters exist.

## 6. Host budget and measured evidence (AUD-29-14)

The R6 design ceiling remains 2 000 new flows/s, 10 000 concurrent and ≤5% CPU
with flat RSS for the server profile. It is **not** proven at that scale by
this session. What was measured on 2026-12-29 is recorded in
`consumption.md` and `raw/apn-consumption-2026-12-29/`: 1 agent, Linux/amd64
container, 500 real loopback TCP flows at 10/s over 50 s (hold 6 s, RST), 30 s
idle baseline; agent PID1 baseline 0.333% one-core / 19.41 MiB peak RSS, load
1.267% one-core / 19.77 MiB peak (0.356 MiB growth); 500/500 flows persisted
closed with conntrack counters. Full 2 000 flows/s, 10 000 concurrent, multi-
agent, long soak, Brain ingest p95 at that rate, Windows agent and Kubernetes/HA
are not measured and must not be extrapolated from this run.

Follow-up measurements 2026-12-30:

- **Continuous ring consumption** (`raw/apn-ring-consumption-2026-12-30/`,
  `scripts/ring_consumption_bench.py`): disposable stack, 1 Linux/amd64
  agent built from this tree, ring enabled on `lo` (2 s / 1 MiB segment,
  2 MiB total, 3 kept), 10 s warm-up, 20 s idle baseline, 60 s load with
  12 000 real loopback UDP datagrams (200/s, 512 B; generator sidecar outside
  the agent cgroup). Agent PID 1: baseline **0.45% one-core** (0.032% host
  relative, NCPU=14) / RSS peak 19.52 MiB; load **5.01% one-core** (0.358%
  host relative) / RSS peak 19.18 MiB (no growth; -0.34 MiB vs baseline end;
  RSS peak-growth threshold 20 MiB passed). Ring after load:
  `capture_continuous_state=running`, 3 segments / 23 084 packets /
  0 dropped, files 3 × `ring-*.pcap` totaling 1 357 812 B (≤2 MiB cap), all
  magic `d4c3b2a1`; heartbeat last segment bytes 993 012. Load phase includes
  normal agent work plus ring capture; single run on a shared dev laptop, not
  R6 scale.
- **R6 load probe** (`raw/apn-load-probe-20261230/`, test binary sha256
  `7e1f7646...`, privileged 2-vCPU container, `GOMAXPROCS=2`, WSL2 kernel
  6.6.87.2, `nf_conntrack_acct=1`, loopback TCP RST, 64 B frames, sensor table
  caps 10 000 / rate ceiling 2 000 / queue 8 192 / 16 workers):
  - `r6_1x` (2 000 flows/s for 6 s): achieved 1 999 flows/s, 11 984 emitted/
    closed, errors 0, drops 0, missing 0, source health ok, listener phase
    CPU **7.65% one-core** (460 ms / 6 014.6 ms), latency p50 0.241 ms /
    p95 0.476 ms / p99 0.727 ms / max 1.713 ms, RSS 14.37 MB.
  - `r6_2x` (4 000 flows/s): achieved 3 999 flows/s, event 2 585 flows/s,
    15 513 emitted/closed, errors/drops/missing 0, listener phase CPU
    **10.65% one-core** (640 ms / 6 011.7 ms), latency p50 0.342 ms /
    p99 0.929 ms / max 1.842 ms, RSS 14.12 MB.
  - `unthrottled`: 32 757 flows/s generated for 6 s; listener phase CPU
    **40.94%** (wall CPU 32.41%), event 3 355 flows/s, 20 225 emitted/closed,
    `source_dropped=35`, `missing_events=5 040`, `table_dropped=0`,
    `queue_dropped=0`, p99 1.281 ms, RSS 14.44 MB.
  - **R6 gate status (2026-12-30):** the ≤5% CPU target at 2 000 flows/s is
    **NOT met** in this 2-vCPU shared-host container (7.65% at 1x; 10.65% at
    2x). These numbers stay as history; the 2026-12-31 native-WSL rerun below
    met the CPU target.
- **R6 rerun 2026-12-31 on native WSL Ubuntu**
  (`raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt`, kernel
  6.6.87.2, 2 vCPU pinned `taskset -c 2,3`, `GOMAXPROCS=2`, 20 s phases, 2 s
  warm-up, 3 repeats): 1x 2 000 flows/s **3.25/3.25/3.40%** (mean **3.30%**),
  2x 4 000 flows/s **4.30/4.45/4.60%** (mean **4.45%**), 10 000 concurrent +
  2 000 new/s **4.27/4.02/3.93%** (mean **4.07%**) with RSS 27–32 MB; all
  phases 0 missing / 0 source drops, p99 ~0.6 ms at 1x. Unthrottled reached
  ~700–805k completed flows/20 s with 0 missing / 0 source drops at 24–27%
  CPU. This meets the ≤5% CPU gate on that 2-vCPU native WSL host; the
  nested-container/VM raw `r6-full-vm.txt` was inflated and is history only.
  **Still not measured:** the 7-day RSS-flat soak (suspended by operator
  decision, not a PASS), spool MB/s, and Brain ingest p95 at sustained load.

## 7. What this design refuses

Unbounded or always-on full-packet capture, automatic upload of the local ring,
or packet payload in flow events; TLS decryption or key material; content
hashing; WFP callout driver; Npcap dependency/DPI claims; rule types beyond
`block | allow | sinkhole`; a second agent `NETWORK_FLOW` producer; flushing a
firewall table the agent does not own. The opt-in continuous ring is a
bounded local forensic buffer, not a silent replacement for flow metadata.
Enforcement is by contract tests and guards: `aegis-ebpf/check-contract.py`,
`internal/event/flow_test.go` (`TestNetworkFlowRejectsPayloadFields`), and
`scripts/ws_check.sh flow-guard` grep the flow package for payload-ish names.

## 8. Live E2E evidence — 2026-12-29

Raw directory:
`docs/benchmarks/5.0/raw/flow-e2e-2026-12-29/` (summary.json, runtime.txt,
flows-response.json, agent-record.json, db-flow-row.json, db-columns.txt,
ui-result.json, ui-flows.txt, ui-flows.png, redacted logs, compose.yml).
Harness: `scripts/flow_e2e.py` + `scripts/flow_e2e_probe.py` +
`scripts/flow_e2e_ui.cjs`. Disposable project `aegis-par-agents-network`;
no mock in the UI (`page.route` forbidden by the harness).

- Stack: own Compose project on a private network with images
  `fga2-aegis-brain:latest` (`sha256:0cc81bdc...`) and
  `fga2-aegis-frontend:latest` (`sha256:69320f72...`) plus Postgres 16,
  Redis, and an agent binary built from this tree (`GOOS=linux/amd64`,
  `-profile sensor`, build version `5.0.0-flow-e2e`, sha256 `6f81644e...`).
- Enrollment: real agent enrollment against Brain, agent record persisted and
  returned by `/api/v1/agents`; `agent_version=5.0.0-flow-e2e`, `os_type=Linux`,
  `capabilities.sensor_mode=fallback` (no eBPF/auditd in the container),
  `last_event_type=METRICS_REPORT` before traffic, then `NETWORK_FLOW` after
  the real loopback TCP flow; status transitions observed online → stale →
  offline → online; logs scanned for secret values and flow payload markers
  (none found; secrets redacted in raw logs).
- Flow: agent `sensor_mode=fallback`, flow source `flow_sensor=conntrack`
  with `nf_conntrack_acct=1` and a raw iptables CT rule in the disposable
  container; real loopback TCP client/server (`127.0.0.1:57476 →
  127.0.0.1:36805`), persisted in `flow_records` as row `id=1`,
  `flow_id=eed032100ff7f70e`, `flow_bytes=426`, `flow_packets=7`,
  `flow_proto=tcp`, `flow_state=closed`, `flow_sensor=conntrack`,
  `direction=unknown`, `owner_process=null`, `dns_qname=null`,
  `flow_truncated=false`. DB columns are metadata-only (no payload columns);
  API `/api/v1/flows` returned the same row (`count:1`, matching fields).
- UI: real frontend through Compose nginx, Playwright Chromium login and
  Firewall page without route interception; the flow row is rendered with
  `sensor: conntrack`, loopback badge, `tcp · closed`, `426 B / 7 pkts`,
  unknown process; 0 page errors, 0 console errors; screenshot committed.
- Pagination contract gap: `/api/v1/flows` returns only `{count, flows}` —
  no `total`, `offset`, `next` — and the UI loads `limit: 100` and filters
  locally (bundle note `records shown (limit 100)`). Declared as a 05/06
  handoff; agent ownership does not change `frontend/**`.
- All 32 harness checks passed and cleanup removed containers, network,
  volumes, build/helper images (`cleanup_ok=true`, no residual resources).

### Follow-up E2E runs — 2026-12-29

Same disposable stack harness, ports and cleanup as above; each directory is a
separate run with its own `summary.json` (all checks true, `cleanup_ok=true`);
the final run includes every feature together.

| Run / raw directory | Checks | Evidence |
|---|---:|---|
| `raw/flow-e2e-owner-2026-12-29/` | 33/33 | Linux `/proc` owner resolution: real loopback TCP flow persisted with `owner_process="python"`; owner resolved before close; no flow payload in logs. |
| `raw/flow-e2e-dns-2026-12-29/` | 43/43 | Configurable resolver log (`AEGIS_RESOLVER_LOG=/state/dnsmasq.log`), outbound TCP flow to `flow-e2e-dns.example` carries `dns_qname`, `owner_process="python"`, DB/API/UI consistent. |
| `raw/flow-e2e-latency-2026-12-29/` | 45/45 | 5 real samples, close in agent container → first `GET /api/v1/flows` visibility, 100 ms poll: min 19.634 ms, p50 86.54 ms, p95/max 126.065 ms, spread 106.431 ms (`latency.json`). |
| `raw/flow-e2e-realtime-2026-12-29/` | 49/49 | `AEGIS_FLOW_OPEN_EMIT_SECONDS=2`, `AEGIS_FLOW_UPDATE_SECONDS=2`: open `established` visible in 2 156.639 ms, update `established` visible before close, same `flow_id`; `realtime_open_before_close=true`, `realtime_update_before_close=true`. |
| `raw/flow-e2e-continuous-2026-12-29/` | 55/55 | Final combined run: `AEGIS_CAPTURE_CONTINUOUS=true`, `lo`, 2 s / 1 MiB segment, 2 MiB total, 3 segments; 3 bounded `ring-*.pcap` files, 4 614 bytes total, all magic `d4c3b2a1`; heartbeat `capture_continuous_state=running`, 44 packets, 0 dropped; flow owner, DNS, latency and realtime checks all pass; cleanup complete. |

## 8.1 Live E2E evidence — 2026-12-30 (capture + on-demand ring upload)

Raw: `docs/benchmarks/5.0/raw/flow-e2e-capture-2026-12-30/` (`summary.json`,
`captures.json`, `latency.json`, API/DB/UI files, `ui-capture.png`,
`ui-flows.png`, redacted logs, `compose.yml`). Same disposable harness, project,
ports and no-mock UI; images rebuilt from this tree:
`apn-aegis-brain:latest` (`sha256:bde5df0f...`, `flows.py` image/local
sha256 `917f1e0a...`) and `apn-aegis-frontend:latest`
(`sha256:4ce34746...`), agent Linux/amd64 sha256 `927b5aee...`.

- **74/74 checks true**, `cleanup_ok=true`, no residual containers, networks,
  volumes, UI or ports.
- Live capture: session `cap_82e18f7980854cf99bf4`, `source=live`,
  `iface=lo`, state `completed`, 52 300 B, magic `d4c3b2a1`, download 200 with
  matching bytes/sha256, audit rows `capture.request` / `capture.upload` /
  `capture.download` all `source=live`; UI Capture page renders the live row
  with Download.
- Ring upload on demand: session `cap_f4324bd1681c48a79475`, `source=ring`,
  `iface=ring`, `duration_s=0`, `max_packets=0`, state `completed`, uploaded
  `ring-20261230T104050.169741034Z-000010.pcap` (34 584 B, magic
  `d4c3b2a1`), download 200 matching bytes/sha256; audit request/upload/
  download all `source=ring`; local ring files still 3 (`count=3`,
  105 912 B, uploaded file present, ≤3 / ≤2 MiB); `POST .../stop` refused
  with 409; UI shows RING badge and no Stop control; continuous heartbeat
  `running`, 3 segments, 2 400 packets, 0 dropped.
- Capabilities: `flow_sensor=conntrack`, `flow_source_health=ok`,
  `flow_source_fallback=""`, `flow_counters=conntrack_dump_refresh`,
  `flow_source_dropped=0` persisted in Brain agent capabilities; flow owner
  `python`, DNS `flow-e2e-dns.example`, realtime open/update and latency
  checks remain green; latency 5 samples min 57.98 ms / p50 96.216 ms /
  p95/max 128.565 ms.
- UI: Capture page row rendered as COMPLETED (case-insensitive check),
  RING badge, 33.8 KB, Download for ring; no page errors.
- **Pagination contract:** the current branch keeps the legacy
  `/api/v1/flows` shape `{count, flows}` (26 rows returned in this run, no
  `total`/`offset`/`next`) and the UI still loads `limit: 100`; the
  pagination implementation exists separately on branch `5.0/par-brain-api`
  (`e253ab0 feat(flows): add offset and total pagination fields`, docs
  `5c4cd20`) and is **not duplicated here**. Reconciliation happens at
  integration; until then the UI limit-100 note remains a known limit, not a
  failed check.
- Other 2026-12-30 raw evidence:
  `raw/apn-flow-fallback-live-20261230/` (Linux AF_PACKET live all-interface
  UDP + DNS correlation, `/proc` fallback liveness, startup proc fallback as
  non-root, conntrack live acct-on/acct-off, worker stop; all PASS),
  `raw/etw-live-20261230/` (elevated helper + `TestETWLiveHelperFileMapping`:
  1 937 JSONL lines, 1 905 NETWORK_DATA, 8 Kernel-Network IDs, loopback v4/v6,
  33 active entries expired; PASS), `raw/apn-load-probe-20261230/`
  (R6 gate missed, see §6), `raw/apn-ring-consumption-2026-12-30/` (ring
  benchmark, see §6).

## 9. Acceptance status and limits

| Area | Status on 2026-12-31 | Evidence / remaining limit |
|---|---|---|
| Linux conntrack → Brain → DB/API → UI | **PASS live** on disposable stack | raw `flow-e2e-2026-12-29/`; loopback TCP close with counters; real UI no mock. |
| Linux AF_PACKET / `/proc` fallback | **PASS live component tests** in disposable containers | `raw/apn-flow-fallback-live-20261230/`: AF_PACKET all-interface UDP + DNS correlation, `/proc` liveness fallback, startup proc fallback as non-root, conntrack acct on/off, worker stop; full agent E2E still used conntrack as primary. |
| Windows ETW / TCP poll | **PASS live helper→mapper→table and full-agent proc poll** | `raw/etw-live-20261230/`: elevated helper captured 1 905 NETWORK_DATA lines across all eight IDs (loopback IPv4/IPv6), `TestETWLiveHelperFileMapping` exit 0; non-elevated token still exits 2. 2026-12-31 disposable elevated VM: `TestWindowsTCPTableSeesLiveConnection` + UDP no-remote PASS; full agent 5.0.0 `sensor` enrolled with `flow_sensor=proc`, `flow_source_health=ok` and emitted a closed outbound `powershell.exe` flow to Brain Postgres/API (`raw/win-r8-live-20261231/`). Full-agent ETW helper E2E and loopback closed row were not observed. |
| Resolver log / DNS qname | **PASS live** (configurable path) + AF_PACKET live DNS test | `raw/flow-e2e-dns-2026-12-29/` and 2026-12-30 E2E correlate `flow-e2e-dns.example`; `raw/apn-flow-fallback-live-20261230/afpacket-live.txt` covers inline AF_PACKET UDP/53 correlation; ambiguous drop/50 qps/120 s covered by flow tests. Default path is Linux-only. |
| Table limits / truncation / owner / realtime / payload guard | **PASS unit + live E2E** | E2E owner (`raw/flow-e2e-owner-2026-12-29/`), realtime open/update and latency (`raw/flow-e2e-realtime-2026-12-29/`, `raw/flow-e2e-latency-2026-12-29/`); limits/truncation/DNS gates in `flow_limits_test.go`, `flow_quality_test.go`, `flow_test.go`, `realtime_test.go`, event contract test. |
| On-demand capture device + Brain/UI path | **PASS live E2E** | `raw/flow-e2e-capture-2026-12-30/` and optimized rerun `raw/apn-flow-e2e-opt-20261230/` (74/74 checks): live `lo` capture 52 660 B, upload, download, audit rows, UI row/Download; cleanup complete. Brain expiry beyond retention remains unit-tested only. |
| Continuous pcap ring + on-demand upload | **PASS live E2E + consumption benchmark** | `raw/flow-e2e-continuous-2026-12-29/`, `raw/flow-e2e-capture-2026-12-30/`, optimized rerun `raw/apn-flow-e2e-opt-20261230/` (ring upload 35 304 B, download, audit `source=ring`, local ring kept 3 files / 71 786 B, stop 409, UI RING/no stop), `raw/apn-ring-consumption-2026-12-30/` (idle 0.45% / load 5.01% one-core, RSS stable, 3 files / 1.36 MB, 0 drop); no automatic upload; non-Linux tap unsupported; single 60 s run only. |
| R6 2 000 flows/s / 10 000 concurrent / soak | **CPU gate PASS on native WSL; soak not run** | 2026-12-31 native WSL 2-vCPU: 1x mean **3.30%**, 2x mean **4.45%**, 10k concurrent mean **4.07%** one-core, 0 missing/0 source drops, RSS 27–32 MB (`raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt`). Prior 2026-12-30 container numbers (6.03%/7.93%/6.56%, FAIL) remain history in `raw/apn-r6-2026-12-30/`. 7-day soak suspended by operator decision (not PASS); spool MB/s and Brain ingest p95 not measured. |
| Windows full agent, R8 firewall, K8s/HA, multi-host, OpenWrt | **PASS live on disposable/dedicated envs; OpenWrt out of scope; soak not run** | Windows full-agent proc E2E and R8 `TestWindowsLiveApplyRollback` PASS with rule absent after rollback (`raw/win-r8-live-20261231/`); 3-node kind HA `K8S_EXIT=0`/`HA failover demo PASS` (`raw/k8s-ha-kind-20261231/`); clean WSL multi-host rerun `W3_EXIT=0`, restore all true (`raw/w3-multihost-20261231/`). OpenWrt excluded by operator; 7-day soak suspended; second-host packet drop not measured. |
| Brain persistence, pagination and UI flow polish | **PASS live E2E** | `raw/flow-e2e-pagination-20261231/summary.json`: 78/78 checks, `cleanup_ok=true`; `/api/v1/flows` returns `{count,total,offset,limit,flows}` (`total=15,offset=0,limit=100`), UI pager and per-page/total note visible, screenshot `ui-pager.png`. Source fields and ring retrieval remain covered by prior E2E rows. |


## 10. Decision record — agent/network-flow follow-up (2026-12-29)

- **Hybrid capture model:** flow metadata (`NETWORK_FLOW`) stays the continuous
  SIEM/NTA producer; packet capture remains bounded and pcap-on-demand, with an
  additional opt-in local pcap ring for forensic context. Continuous packet
  storage is never the default and is never uploaded automatically.
- **Linux owner:** resolve process identity from `/proc` socket inodes every
  2 s only for live entries, best effort and bounded; conflicts are never
  overwritten. This avoids a new kernel dependency and needs no elevated
  helper beyond `/proc` readability.
- **DNS:** make the resolver log path configurable via `resolver_log` /
  `AEGIS_RESOLVER_LOG`, keeping the dnsmasq default on Linux and disabling it
  explicitly with `off|none|disabled`; no separate AF_PACKET DNS sniffer was
  added.
- **Realtime cadence:** default open snapshot at 5 s and update every 30 s,
  configurable (`-1`/`0` disables via environment); zero-value flow options
  preserve the legacy 300 s / +1 MiB / +100k rule. Real-time here means
  near-real-time with event-loop, channel, HTTP and Brain ingest jitter, not
  hard real-time; measured close-to-API visibility on the lab stack is
  p50 ≈ 83–87 ms / max ≈ 126–130 ms with 100 ms polling.
- **Continuous ring:** off by default, local only, bounded by segment count and
  bytes (clamped hard maxima), refused at the storage watermark, with state
  in heartbeat `capabilities`. UI/Brain retrieval is handed to 06, Brain flow
  health persistence and pagination to 05.
- **Verified limits kept explicit:** Windows ETW live/UAC and Windows DNS were
  not executed; R6 scale/soak, OpenWrt/K8s/HA and continuous-capture
  consumption benchmarks were not measured; no native client sound was
  available in this environment.

Follow-up decisions — 2026-12-30:

- **Ring upload is on demand only:** the opt-in local ring stays bounded
  (default off, no automatic upload, storage watermark); an operator request
  with `source=ring` / `iface=ring` triggers `CAPTURE_RING_UPLOAD` of the newest
  segment (finished preferred, active fallback) and keeps the local file.
  Brain derives `source` from `iface == "ring"`, keeps the additive response
  `source`, writes `capture.request`/`capture.upload`/`capture.download` audit
  rows with `source`, refuses stop with 409, and maps failed `CAPTURE_*` ACKs
  to session `failed`. No database migration was added.
- **Flow source status in capabilities:** `flow_sensor`, `flow_source_health`,
  `flow_source_reason`, `flow_source_fallback`, `flow_counters` and
  `flow_source_dropped` are included in heartbeat `capabilities` and persisted
  by Brain; the nested `sensor` object is still not persisted.
- **Linux fallbacks and Windows ETW live:** AF_PACKET/proc/conntrack live
  component tests passed in disposable containers; elevated Windows helper ETW
  capture passed the real consumer test. Full Windows agent host E2E, OpenWrt,
  K8s/HA and soak are not claimed.
- **R6 honesty:** the 2 000 flows/s ≤5% CPU gate is not met on the 2-vCPU
  shared-host container (7.65% at 1x, 10.65% at 2x in the first probe; 6.03%
  at 1x, 7.93% at 2x after the 2026-12-30 optimization); record the measured
  numbers as a gap, do not claim GA scale sign-off. Ring consumption is measured
  only for a 60 s loopback UDP run on the dev laptop.

Follow-up 2026-12-31: native-WSL R6 met the ≤5% CPU gate at 1x/2x/10k
(see §6 and §11); Windows full-agent proc E2E and R8 live firewall,
3-node kind HA (`K8S_EXIT=0`) and the clean WSL multi-host rerun passed;
the 7-day soak remains suspended by operator decision and OpenWrt is out
of scope.

## 11. Optimized-agent rerun — 2026-12-30

After the sensor reliability and flow hot-path changes, the disposable E2E was
run again with images rebuilt from this worktree:
`raw/apn-flow-e2e-opt-20261230/` — **74/74 checks true**, `cleanup_ok=true`,
agent sha256 `302a5544…`, Brain image id `sha256:eb1ba773…`, frontend image id
`sha256:0f50b75d…`. It repeated live `lo` capture (52 660 B, download match,
audit), on-demand ring upload (35 304 B, download match, audit `source=ring`,
local files kept, stop 409), metadata-only DB/API flow, owner process, DNS
correlation, online/stale/offline transitions, continuous ring heartbeat and
no-mock UI (Capture and Flows screenshots visually inspected). Latency 5
samples: min 27.633 / p50 42.949 / p95/max 89.599 ms.

The probe harness (`scripts/flow_e2e_probe.py`) now caches the session token
inside the disposable Brain container and validates it with `/api/v1/auth/me`
before reuse; a fast run had hit Brain's `10/minute` login limit with repeated
per-command logins (429). The successful run made 2 logins and 0 `429`.
`/api/v1/flows` now returns `{count,total,offset,limit,flows}` on this branch
(pagination integrated; UI pager/limit-100 verified in
`raw/flow-e2e-pagination-20261231/`, 78/78 checks, `cleanup_ok=true`).

R6 rerun 2026-12-31 on native WSL Ubuntu: 1x mean 3.30%, 2x mean 4.45%,
10k concurrent mean 4.07% one-core with 0 missing/0 source drops (see §6 and
`raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt`); ≤5% CPU gate met on
that host, 7-day soak not run (suspended by operator). R7 nftables live check
was rerun in a disposable privileged container (`raw/apn-r7-nftables-20261230/`,
exit 0, ruleset hash `f0b1ae3536736b337e3dfdce1e9e8503`); R8 Windows live
`TestWindowsLiveApplyRollback` PASS on a disposable elevated VM 2026-12-31
with rule absent after rollback (`raw/win-r8-live-20261231/`). K8s 3-node kind
HA (`raw/k8s-ha-kind-20261231/`, K8S_EXIT=0) and WSL multi-host rerun
(`raw/w3-multihost-20261231/`, W3_EXIT=0, restore all true) passed.

### Evidence added 2026-12-31 (branch `5.0/par-agents-network`)

- **R6 native WSL**: `raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt` —
  1x mean 3.30% CPU, 2x mean 4.45%, 10k concurrent mean 4.07%, 0 missing/0
  source drops; live conntrack/cost probe in the same directory.
- **Flow E2E pagination (API + UI)**: `raw/flow-e2e-pagination-20261231/summary.json`
  — `passed=true`, `cleanup_ok=true`, 78/78 checks; `api_pagination` has
  `total=15,count=15,offset=0,limit=100`; screenshot `ui-pager.png`.
- **Windows R8 + agent E2E**: `raw/win-r8-live-20261231/win-live-tests.txt`
  (TCP/UDP owner-table tests and `TestWindowsLiveApplyRollback` PASS, rule
  absent after rollback); `win-flow-record.json` and `win-api-flows.json`
  (closed `powershell.exe` flow, `flow_sensor=proc`, same record through API).
- **Kubernetes HA**: `raw/k8s-ha-kind-20261231/` — 3-node kind cluster,
  `K8S_EXIT=0`, `HA failover demo PASS`, PDB minAvailable 2, drain rollout,
  health alive before/after.
- **Multi-host WSL rerun**: `raw/w3-multihost-20261231/` — `W3_EXIT=0`,
  `multihost-failover.json` `passed=true`, `lost_before=0`, `lost_after=0`,
  all `restore-check.json` booleans true.
