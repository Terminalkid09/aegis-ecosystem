# Flow capture — design, current producer and evidence (WS-R)

Started 2026-12-13 on `5.0/ws-s-schema`. This file is the WS-R evidence and
reference document (C9). Section `design — R0` records the target design
approved for 5.0; the **Implementation status** subsection in each section
states what the current `feat/sensors` producer actually does and where it
differs. Unimplemented or unverified design points are marked as limits, not
claimed as shipped.

The Network lane's `feat/network-flow` branch contains a newer, separately
hardened producer (live conntrack/AF_PACKET/Windows tests, close-time
timestamps, ambiguous-DNS drop, 50 qnames/s gate, owner resolution, and
resolver-log polling with push active). It is **not merged** into this branch.
The Linux resolver-log rotation fix from `37b33e8` is present here, and the
agent wiring now polls it with a push source active as well; the remaining
hardening listed above is still absent from this branch's `internal/flow`.

## design — R0

### 1. Data source per OS, and why

| Platform | Primary source | Fallback | Why |
|---|---|---|---|
| Linux server/endpoint | conntrack events over netlink (`NFNL_SUBSYS_CTNETLINK`) | `AF_PACKET` socket with a BPF filter that reacts to SYN/FIN/RST and first packet of a tuple | Conntrack is the kernel's own flow table: 5-tuple, state and counters with no packet copy. AF_PACKET only builds tuples from headers when the conntrack module is absent — a declared degradation (`flow_sensor=af_packet` in every event, heartbeat says so), never a silent zero. |
| Linux router (OpenWrt, G7) | conntrack netlink when the module is loaded | AF_PACKET as above; `/proc/net/nf_conntrack` polling at 5 s if neither socket is permitted | Same order as server. On a router the conntrack table also covers transit traffic, which is the point of the profile: direction `transit` only exists here. |
| Windows endpoint | ETW `Microsoft-Windows-Kernel-Network` TcpIp events, already emitted by `aegis_etw.c` and mapped in `internal/guard/etw` | `GetExtendedTcpTable` polling at 5 s for the local leg | No Npcap, no driver, no new service (R3). ETW sees remote leg + counters; the table poll completes the local tuple. Owning process comes from the ETW event when present. |
| Windows where ETW cannot start (non-elevated) | `GetExtendedTcpTable` polling only, `flow_sensor=proc` | — | Honest degradation, same rule as S3: the heartbeat `sensor_mode` stays `fallback` and flow events say `proc`. |

One producer per event kind: `aegis-agent/internal/flow/` is the only
`NETWORK_FLOW` producer in the agent. WS-NF (§8) is a Brain-side collector
that maps *exported* flows into the same kind; it is not a second agent
producer and never runs on the endpoint.

#### Implementation status on `feat/sensors`

`flow.StartSources` runs once at startup from `Agent.runFlowLoop`. It does not
fail over again if a listener ends later: a `Recvfrom`/socket error in the
started source returns from its goroutine, while `flow_sensor` keeps its
startup value and the poller is not restarted.

| Platform | What the current producer actually starts | Current limits |
|---|---|---|
| Linux (server, endpoint and router profiles) | 1. ctnetlink (`AF_NETLINK`, `NETLINK_NETFILTER`, groups `0xFF`). 2. On socket/bind failure, `AF_PACKET` raw socket bound to interface `lo` only. 3. If neither starts, `/proc` polling every 5 s: `/proc/net/nf_conntrack`, else `/proc/net/tcp` + `/proc/net/udp`. Resolver-log polling (§4) runs every 5 s independently of the selected source. | Conntrack parser is IPv4 only (dotted IPv4 attributes), keeps the original tuple and original counters only, sets `direction=unknown`, `established` only on `IPS_CONFIRMED`, and closes on destroy. AF_PACKET has **no BPF filter**, binds `lo` only (not the default-route interface), parses IPv4/VLAN only (IPv6 rejected), sets `direction=unknown`, counts per-packet increments, treats any FIN/RST as close, and can parse inline UDP/53 questions while it is the active source. `/proc` path is IPv4 only (`tcp6`/`udp6` are not read), listeners are skipped, proc files have no counters, entries missing from two consecutive 5 s snapshots close as `closed`. Router profile changes only table cap/rate (2 048/200); no `transit` derivation or OpenWrt-specific code exists here. |
| Windows | `StartSources` has no push source; it sets `flow_sensor=proc` and returns `started=false`. The 5 s poll calls `GetExtendedTcpTable(AF_INET, TCP_TABLE_OWNER_PID_ALL)` and folds IPv4 TCP rows into the table. | IPv4 TCP only: no IPv6, no UDP, no counters, no process-name lookup in the poll (only `OwnerPID`). `direction=outbound` is set only for `ESTABLISHED`; other rows are `unknown`. ETW `CONNECTION_ESTABLISHED` guard events are not a `NETWORK_FLOW` producer; `emitGuardEvent` only calls `EnrichByDst(host, port, pid, process)` to attach owner identity to a matching live entry (destination heuristic). No resolver-log source. Live Windows/ETW validation is not claimed here. |
| Other OS | `StartSources` sets `flow_sensor=proc`, returns `started=false`; `pollFlowsOnce` is a no-op. | No records are produced; declared empty/degraded source. |

### 2. The event — frozen field list (C2, §4a of `docs/EVENT_SCHEMA_V2.md`)

Field names below are the frozen contract names (`flow_proto`,
`flow_state`, …), not the shorthand in the WS-R brief. All optional except
the 5-tuple. No payload field exists; the contract validator
(`aegis-ebpf/check-contract.py`), `ws_check.sh flow-guard` and
`internal/event/flow_test.go` enforce that.

Linux (conntrack), one closed flow:

```json
{"agent_id":"a1","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z","schema_version":2,"flow_id":"9f2c1e…","src_ip":"10.0.0.5","src_port":51244,"dst_ip":"203.0.113.10","dst_port":443,"flow_proto":"tcp","direction":"unknown","flow_state":"closed","flow_bytes":4096,"flow_packets":12,"dns_qname":"example.com","flow_sensor":"conntrack","flow_truncated":false}
```

Windows (`proc`, the only active source on this branch), same shape with
`flow_sensor=proc`; `owner_process`/`pid` are present only when ETW enrichment
matched a live entry (absent, never `""`):

```json
{"agent_id":"a2","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:01Z","schema_version":2,"flow_id":"b71d4a…","src_ip":"10.0.0.9","src_port":49812,"dst_ip":"198.51.100.7","dst_port":80,"flow_proto":"tcp","direction":"outbound","flow_state":"closed","flow_bytes":0,"flow_packets":0,"flow_sensor":"proc","flow_truncated":false}
```

`flow_id` is `sha256(proto|srcIP|srcPort|dstIP|dstPort|firstSeenUnixNano)`
truncated to the first 8 bytes (16 hex characters). `timestamp` is the flow's
first-observation time (`firstSeenAt`), not close/emit time; periodic, closed
and expired copies of the same flow retain the `flow_id` and `timestamp`.
`direction` uses the closed set `inbound | outbound | transit | unknown`.
Current producers emit only `unknown` (Linux conntrack/AF_PACKET/proc and
Windows non-established rows) and `outbound` (Windows established TCP rows);
`inbound` and `transit` are never produced on this branch.

`owner_process`/`pid`: Linux never supplies it. Windows TCP poll supplies
`pid`; `owner_process` is added only when an ETW `CONNECTION_ESTABLISHED`
guard event marks the same destination host/port. `dns_qname` comes only from
DNS correlation (§4). `flow_exporter` is absent for every agent-produced flow
(the contract amendment for WS-NF is already recorded in
`docs/EVENT_SCHEMA_V2.md`; the collector itself is not implemented here).

### 3. Flow table, state machine and timeouts

Target design: one bounded table per agent process. Entry lifecycle
`new → established → closed` on FIN/RST (TCP) or protocol close;
`→ expired` on idle timeout. Expiry emits `flow_state=expired`, never
nothing. Long-lived flows emit a periodic update (`flow_state=established`,
counters-to-date) so a consumer can see them before close.

| Protocol | Close condition | Idle timeout | Periodic update |
|---|---|---|---|
| TCP | FIN seen both ways, or RST any way | 300 s after last packet | every 300 s or +1 MiB / +100 000 packets, whichever first |
| UDP | idle | 60 s | every 300 s or +1 MiB, whichever first |
| ICMP | idle | 30 s | none (short by construction) |
| other | idle | 60 s | every 300 s |

Caps (every cap is a number; hitting one is counted, §5):

| Cap | router profile | endpoint profile | server profile |
|---|---|---|---|
| Concurrent flows (table entries) | 2 048 | 4 096 | 10 000 |
| New flows/s sustained ceiling | 200 | 1 000 | 2 000 |
| Emission batch | 100 events or 1 000 ms, whichever first | same | same |
| Spool queue before backpressure | 1 024 events | 4 096 events | 8 192 events |

Eviction: when the table is full, the least-recently-active entry is
evicted and emitted as `expired` with `flow_truncated=true` — counted
(`aegis_flow_evicted_total`), never silently dropped. Above the new-flows
ceiling the source samples 1:N (N starts at 2, doubles per second over
ceiling up to 64, halves per second under): sampled-out tuples are
counted (`aegis_flow_sampled_total`) and the sampling factor is reported
in the heartbeat flow summary. Backpressure order is fixed: sample first,
then evict, then — only if the spool queue is full — drop oldest queued
event and count it (`aegis_flow_dropped_total{reason="spool_full"}`),
with one log line per interval, never per event.

#### Implementation status on `feat/sensors`

- **Table and IDs.** `internal/flow.Table` keys on the 5-tuple and matches the
  reverse tuple so two legs of one flow merge. New entries take source state
  (`new` default) and become `established` when a later observation says
  `established` or packets > 1. Cumulative source counters keep the maximum;
  AF_PACKET incremental counters are added. `CloseSeen` emits `closed` and
  deletes the entry immediately (single FIN/RST is enough on AF_PACKET;
  conntrack destroy sets it). Poll snapshots (`ObserveSnapshot`) close entries
  missing for more than twice the poll interval (10 s at the 5 s cadence) as
  `closed`, not `expired`. `Tick` runs every 1 s and emits idle entries as
  `expired` using the same protocol timeouts (TCP 300 s, UDP 60 s, ICMP 30 s,
  other 60 s).
- **Periodic updates.** `Tick` emits a periodic record only for entries in
  `established` state, at 300 s or when the bytes/packets delta reaches 1 MiB /
  100 000 since the previous periodic emit. A `new` entry that reaches the
  300 s mark records the emit markers but emits nothing. There is no separate
  "none for ICMP" rule in code: any established entry (including ICMP from
  `/proc` or conntrack) follows the same periodic rule.
- **Caps and sampling.** Capacity is 2 048 router, 10 000 sensor-mode server,
  4 096 otherwise; sampler ceilings are 200 / 2 000 / 1 000 accordingly. On a
  full table the oldest `lastSeen` entry is emitted as `expired` with
  `Truncated=true` and `Evicted` increments (O(n) scan per eviction). The
  sampler resets each second; `count <= ceiling` always admits; above the
  ceiling admission is every `factor`-th tuple, starting at 2, doubling while
  `count > ceiling*factor` up to 64, and decrementing by one after an
  at-or-under-ceiling window. `SampleFactor` is kept in `Table.Stats` but is
  **not** sent in the heartbeat.
- **Channel and delivery.** Every profile uses a 8 192-record `flowCh`; if it
  is full the record is destroyed and `flowDropped` increments (exposed as
  `flow_dropped` in the heartbeat). In the normal sensor/endpoint startup the
  outbox already exists, so each record goes through `emitSensorEvent` →
  shared S6 budget → shared encrypted spool outbox (batching/spooling/drop
  counters live in the outbox). The direct legacy path in `runFlowSender`
  (only when no outbox is attached) accumulates up to 100 records or flushes
  every 1 s, posts a batch, then falls back to single `POST`s; it has its own
  budget check. There is no per-profile 1 024/4 096 flow spool queue: the
  only spool is the shared outbox spool, so its full/dropped state appears as
  `outbox_dropped`/`outbox_failed`, never as a labeled `flow_dropped{reason}`.
  Flow channel drops are logged only once when the producer stops.

### 4. DNS qnames (R4)

Two sources, both qname-only: (a) managed resolver logs on routers
(dnsmasq/Unbound query lines: client IP + qname — the C1 answer: resolver
where one exists); (b) endpoint UDP/53 header + question-section parsing
only. No answers, no TXT/HTTPS records, no payload stored.

Correlation: qname → flow by (client IP, dst port 53/server, 5-tuple
window). Window = 120 s before the flow's first packet. Pending-qname
map cap 4 096 entries per host; a qname with no matching flow inside the
window is dropped and counted (`aegis_flow_dns_orphan_total`). Sustained
cap 50 qnames/s/host adopted into flows; above it, counted sampling with
the same 1:N rule as §3 (`aegis_flow_dns_sampled_total`). A 200 qname/s
burst therefore ends sampled or counted, never queued without limit.

#### Implementation status on `feat/sensors`

- **Resolver log (Linux only).** `flow.TailResolverLog` tails the fixed path
  `/var/log/dnsmasq.log` (not configurable) every 5 s, including while a push
  source is active. `Agent.pollFlows` now always calls `pollResolverLog`; the
  proc poll is still skipped when push started (`internal/agent/flow.go`,
  `flow_linux.go`, `flow_resolver.go`). The cursor is inode-bound: a replaced
  path (even a larger file), a rotated file, or an in-place truncation resets
  the offset to zero; a trailing partial line stays unconsumed until its
  newline arrives. A line longer than `ResolverLogMaxLineBytes` (64 KiB) is
  discarded as a unit and counted in the skipped return value, which is logged
  at debug (`resolver log: linee troppo lunghe ignorate`) but not exported as
  a metric. Only dnsmasq-shaped `query[...] <qname> from <clientIP>` lines are
  parsed; Unbound lines are not handled by this parser.
- **Correlation.** `ObserveDNS(clientIP, qname, now)` appends to a per-client
  FIFO pending list with a global cap of 4 096 entries; overflow increments
  `DNSSampled` and drops the new name. When a new flow entry is created,
  `takeDNSLocked` discards pending names older than 120 s (counting them in
  `DNSOrphan`) and consumes the oldest remaining name for that source IP.
  Multiple pending names for one client are therefore matched FIFO (a guess),
  not dropped as ambiguous; there is no 5-tuple, destination port 53, or
  resolver answer-IP check and no client fairness. `Tick` also expires
  pending entries older than 120 s and counts them `DNSOrphan`. There is no
  50 qnames/s/host rate ceiling or 1:N DNS sampler in this branch; the only
  limit is the 4 096-entry queue cap.
- **Inline UDP/53 (AF_PACKET only).** When AF_PACKET is the active source it
  parses IPv4 UDP frames with destination port 53 and reads only the DNS
  header/question (`ParseFrameDNS`/`ParseDNSQuestion`); responses are ignored.
  With conntrack as primary, inline DNS parsing does not run; only the
  resolver log supplies qnames.
- **Exposure.** `Stats.DNSOrphan`, `Stats.DNSSampled` and the skipped-line
  count are not included in the heartbeat `sensor` object and no Prometheus
  series exists (§5).

### 5. Counters (C3 naming; label sets are frozen once shipped)

- `aegis_flow_events_emitted_total` — closed/expired/periodic events sent.
- `aegis_flow_evicted_total` — LRU evictions at table cap.
- `aegis_flow_sampled_total` — tuples skipped by 1:N sampling.
- `aegis_flow_dropped_total{reason}` — `reason ∈ spool_full | dns_orphan | bad_record`.
- `aegis_flow_dns_orphan_total`, `aegis_flow_dns_sampled_total`.
- `aegis_capture_sessions_active` (gauge, `max` aggregation),
  `aegis_capture_bytes_written_total`, `aegis_capture_sessions_refused_total{reason}` (`watermark | role | busy`).
- `aegis_policy_pending` (gauge) — device up, Brain unreachable, operator
  ruleset left in place (R7/R8 fail-open, counted).

#### Implementation status on `feat/sensors`

The `aegis_flow_*`, `aegis_capture_*` and `aegis_policy_pending` names above
are the C3 design target. **No Prometheus series is emitted by the current
agent** and no Brain-side mapping for these flow/capture names was verified in
this branch; `flow.go` only carries a comment about that intended mapping.
The current wire exposure is the heartbeat `sensor` JSON object:

- From `Table.Stats()`: `flow_sensor`, `flow_active`, `flow_emitted`,
  `flow_evicted`, `flow_sampled` (the new-flow sampler count). `Table.Stats()`
  also computes `Dropped` (bad/invalid records), `BadRecord`, `DNSOrphan`,
  `DNSSampled` and `SampleFactor`, but none of these is copied to the
  heartbeat.
- Separately, `flow_dropped` is `Agent.flowDropped`, the count of records
  dropped because the 8 192 channel was full. It is not the table's bad-record
  counter and carries no reason label.
- Shared S6 counters are also sent: `budget_events/bytes/dropped/max_events/
  max_bytes` and `outbox_received/sent/spooled/replayed/dropped/corrupted/
  failed`. The flow producer has no separate outbox; flow drops after the
  channel are counted there.

### 6. Bounded packet-capture sessions (R5) — included by operator decision

A session, not a mode. Lifecycle `proposed → running → completed → expired`
(a session that is never collected still expires and is deleted).

- **Who can start one:** an authenticated operator holding the `deploy`
  permission (the same gate as scan-via-agent), on one named device,
  with a mandatory reason string. Every transition writes a Brain audit
  row. The agent refuses a session while another is `running` on the
  same device (`busy`).
- **Three caps, first one reached ends the capture:** duration **300 s**,
  bytes **64 MiB**, packets **100 000**. Numbers live in config (`R5`
  section), not constants buried in code.
- **Storage watermark refusal:** refused before start when the spool
  filesystem is ≥ 85% full **or** free space < 2× the byte cap (router
  floor: < 128 MiB free). The refusal error carries the watermark numbers.
- **Storage:** pcap ring buffer in the spool directory on the device;
  one upload over the authenticated channel when a cap ends the session;
  Brain stores it under the capture-session record; device copy deleted
  after confirmed upload; Brain copy deleted at expiry, default
  retention **7 days** (configurable 1–30 days).
- **Never:** decrypted, content-inspected, or kept as a second copy
  beyond retention. Chain-of-custody is **not** claimed (§9).

#### Implementation status on `feat/sensors`

- **Device manager (`internal/capture`).** Session files are
  `<session>.pcap` in `<agent home>/capture` (fallback: directory of
  `SpoolFile`, else `.`), created 0700 directory / 0600 file; this is one
  file per session, not a ring buffer in the spool directory. `ClampConfig`
  caps: duration `300 s`, bytes `64 MiB`, packets `100 000`; defaults when
  omitted: `60 s`, `16 MiB`, `20 000`. Retention defaults to `7 days` and is
  clamped to at most `30 days`; there is no lower-bound config enforcement
  beyond defaulting non-positive values to 7 days. `StateProposed` exists as
  a constant but `Start` goes directly to `running`; the state machine is
  `running → completed → expired`.
- **Start refusals.** `Manager.Start` requires non-empty session id, actor and
  reason (the agent also clamps incoming `CAPTURE_START` fields); refuses when
  filesystem use is `≥ 85%` or free space is less than
  `max(2 × session MaxBytes, 128 MiB)` (the 128 MiB floor is applied to every
  profile that can call the package); refuses a second running session
  (`busy`). The refusal error text contains the watermark numbers. Role
  checking (`deploy`) and Brain audit rows are not implemented in this device
  package and were not verified here.
- **Tap and upload.** Linux `startCaptureTap` binds an `AF_PACKET` raw socket
  to the requested interface (default `lo`) with no BPF filter and writes raw
  frames to pcap until a cap stops the session; non-Linux platforms return
  `capture tap not supported on this platform` instead of writing an empty
  file. `CAPTURE_STOP` stops on explicit command. Agent loop ticks every 1 s
  (duration cap, retention sweep) and scans pending uploads every 2 s; failed
  uploads retry after 30 s; a confirmed upload (`UploadFile` to
  `/capture/sessions/<id>/upload`) deletes the local file. Device `Sweep`
  deletes completed files after their configured retention. Brain-side
  storage, role gate, audit rows and expiry of the Brain copy are outside
  this branch and are not verified here.
- **Limits.** No Prometheus capture counters; no content inspection; no live
  capture E2E on this branch (unit tests cover caps, watermark, busy and
  retention framing).

### 7. Host budget (R6) and retention

Server profile ceiling from the brief, kept verbatim: **2 000 new
flows/s, 10 000 concurrent, ≤ 5% CPU**, RSS flat over the formal soak.
Router/endpoint ceilings are §3's table (200/1 000 new flows/s) — at
those rates the budget is the table cap + sampling rule, not CPU.
Emission is batched (§3) through the existing encrypted spool; the
spool write path is measured in MB/s in R6's evidence. Brain retention
for flow events is the WS-A A6 retention policy (one policy for event
kinds; flow volume is why A6 exists). Ingest p95 must stay within the
Wave 0 baseline (T8) or the ceiling is lowered and the change recorded
here — the budget bends, the agent does not fall over.

#### Implementation status on `feat/sensors`

The table caps/sampler and shared S6 budget/outbox exist as described in §3.
The **≤ 5% CPU / RSS flat soak, spool MB/s measurement, 2 000 flows/s
loadtest and Brain ingest p95** are R6 targets: they were not measured on
this branch (no flow loadtest/soak evidence exists in this lane's checks).
Brain flow retention via A6 is likewise not verified here. Do not treat the
numbers in this section as measured results.

### 8. WS-NF — NetFlow/IPFIX collector (new stream, operator decision)

Deviation, stated plainly: `PLAN_5.0.md:590` and the WS-R brief put
NetFlow/IPFIX/sFlow ingestion out of 5.0. The operator's recorded answers
(A1/B1/C1/D1, 2026-12-12, reaffirmed 2026-12-13) put it in 5.0 as a
separate stream because commercial routers are the target and the agent
cannot be installed on them. This design therefore covers a **Brain-side
collector**, not an agent feature:

- **Listeners:** UDP 2055 (NetFlow v5/v9) and UDP 4739 (IPFIX) on the
  Brain host only, in a dedicated collector process/container. Nothing
  new is opened on any endpoint.
- **Source ACL is the authentication:** NetFlow is unsigned UDP. An
  exporter IP not on the per-site allowlist is dropped and counted
  (`aegis_netflow_dropped_total{reason="acl"}`); per-exporter rate cap
  50 000 flows/s → excess counted (`reason="rate"`). IPFIX over TLS
  (RFC 7011) is supported where the exporter offers it; plain UDP
  remains ACL-only and is documented as spoofable-by-design inside the
  ACL boundary.
- **Bounds:** template cache ≤ 1 024 templates per exporter, ≤ 4 096
  total; datagram size ≤ 1 500 B payload accepted, larger are dropped
  counted; flowset cache keyed by (exporter, template id, observation
  domain). Dedup key (exporter, sysUpTime, flow sequence) within a 120 s
  window — a replayed datagram stores once, counted as
  `aegis_netflow_duplicates_total`.
- **Mapping to `NETWORK_FLOW`:** 5-tuple, proto, counters, start/end →
  state `closed`; direction from ingress/egress interface indices when
  the exporter provides them, else `unknown`; `owner_process` never
  (absent); `dns_qname` never (NetFlow carries no names — C1's resolver
  logs remain the DNS path); `flow_id` = hash(exporter, 5-tuple, start).
- **Contract status:** `CONTRACTS.md` and `docs/EVENT_SCHEMA_V2.md` already
  record the WS-NF amendment: `netflow` is in the `flow_sensor` closed set and
  `flow_exporter` is an optional field for collector flows (absent for
  agent-produced flows). `internal/flow` defines `SensorNetflow` and the event
  carries `flow_exporter`, but **no collector or producer exists on this
  branch**, so agent events never use them.
- **Router matrix (B1):** the agent-side router profile (G7) targets
  linux/amd64, linux/arm64, linux/arm (armv7), linux/mipsle — built from
  one commit for all four, executed only where a device exists; the
  collector is arch-independent (Brain host). Dry-run/apply evidence per
  arch stays `not executed` until hardware exists (P5 rule).

### 9. What this design refuses

Continuous full-packet capture; TLS decryption or any key material;
payload storage in any event (continuous path); content hashing; a WFP
callout driver; an Npcap dependency; DPI product claims; rule types
beyond `block | allow | sinkhole` (WS-N owns the model); a second
`NETWORK_FLOW` producer in the agent; flushing a firewall table the
agent does not own. The contract checks are the enforcement points, not
this paragraph: `aegis-ebpf/check-contract.py` rejects payload-ish fields in
flow events, `scripts/ws_check.sh` (`flow-guard`) greps the flow package for
payload-ish names, and `internal/event/flow_test.go` has
`TestNetworkFlowRejectsPayloadFields`. These checks cover the event schema
and package guard, not every runtime claim in this design.

### 10. Acceptance trace (design → task)

| Design section | Task it unblocks | Target proof | Status on `feat/sensors` |
|---|---|---|---|
| §1–§2 | R2, R3 | 500 flows across NAT = 500 events, correct direction/counters; Windows parity corpus | **Partial / unit only.** Unit tests cover conntrack/proc/tcptable/frame parsing; current producer has the source limits in §1; no live NAT/Windows-ETW proof on this branch. |
| §3, §5 | R2, R6 | table stays under cap; evicted/sampled counters move; 2× ceiling loadtest RSS flat | **Partial.** Table cap, eviction, sampler, timeout and channel-drop behavior have unit tests; no loadtest/RSS soak and no Prometheus exposition. |
| §4 | R4 | wildcard test domain resolves client→qname; 200 qname/s burst absorbed-or-counted | **Partial.** Unit tests cover resolver tailer rotation/truncation/64 KiB line and client-FIFO correlation; no 50/s gate, no wildcard/Brain DNS E2E on this branch. |
| §6 | R5 | three tests, one per cap; watermark refusal; upload-once then expiry | **Partial / unit only.** Device cap clamping, watermark, busy and retention tests exist; no live Linux capture/upload or Brain expiry E2E here. |
| §7 | R6 | CPU ≤5% + ingest p95 vs Wave 0 baseline | **Not started / not measured** on this branch. |
| C11 + §5 | R7, R8 | dry-run prints exact invocation; apply blocks a test address; rollback byte-identical | **Not verified in this flow-capture pass.** |
| §8 | WS-NF | contract amendment, then parser/ACL/dedup tests on captured v5/v9/IPFIX datagrams | **Contract amendment recorded; collector not implemented** on this branch. |

## evidence

Current implementation evidence on `feat/sensors` (2026-12-26, local):

- `go test ./internal/agent ./internal/guard/spool ./internal/guard/outbox ./internal/kernel -count=1` — PASS. Added/covering tests:
  `TestPollResolverLogAdoptsQueriesAcrossRotationAndOversizedLine`,
  `TestPollResolverLogMissingFileIsNoop` (resolver log runs with
  `pushStarted=true`, skips/continues after oversized line, resets across
  rename to a larger file); `internal/flow` existing
  `TestTailResolverLog*` (inode/64 KiB/truncation/partial line);
  `TestSensorHeartbeatWithoutSummaryReportsFallbackAndHidesSecret`,
  `TestEnsureIdentitySensorEnrollmentFailureLeavesNoIdentity`,
  `TestEnsureIdentitySensorRejectsChangedServerPin`,
  `TestHandleEBPFFailureWithoutAuditdLeavesAuditdFalse`,
  `TestStreamEBPFCollectorCleanExitEmitsThenDeclaresFallback`,
  `TestSensorStateExposesDroppedEventsAndFlowFailures`;
  spool/outbox fixtures used by `TestFlowSenderUsesBudgetAndOutboxInSensorProfile`
  cover legacy batch vs outbox behavior.
- Full flow/spool/outbox/agent checks, race, vet, Linux cross-build/vet,
  packaging helper tests, eBPF contract check, `ws_check.sh s/g/r` and
  `git diff --check` are recorded in `sensor-inventory.md` §12.11 for this
  change set. `ws_check.sh d` remains affected only by the pre-existing
  untracked excluded `docs/AEGIS_5.0_ACTION_PLAN.md` link.

Prior Phase 1 verification (2026-12-13, this tree, local) recorded: Go tests
all packages ok, Brain pytest 691 passed / 256 skipped, Kraken suite ok after
installing `pyftpdlib==2.2.0`, `check-contract.py` ALL PASS, frontend
lint+build ok, Docker stack rebuilt and `api_smoke` ALL PASS, Playwright
smoke+session 9 passed. That pass predates the flow producer and does **not**
prove flow production, live Windows/ETW, Linux router/OpenWrt, hardware
sensors, packet-capture E2E, or device enforcement.
