# Flow capture — design and evidence (WS-R)

Started 2026-12-13 on `5.0/ws-s-schema`. This file is the single evidence
file for WS-R (C9). Section `design` is R0: no code shipped with it.

Decisions taken by the operator on 2026-12-13, recorded here because R0 has
to design for them: (1) all remaining streams run in plan order, verified
phase by phase; (2) the maximum perimeter is in — bounded packet capture
(R5), the router profile (G7), and a NetFlow/IPFIX collector as its own
stream (WS-NF, answers A1/B1/C1/D1 recorded 2026-12-12); (3) nothing is
pushed until the operator says so. Item (2) deviates from the
`Out of scope` line of `WS-R-flow-visibility.md` and from `PLAN_5.0.md:590`;
the deviation and its contract cost are stated in §8 below, not hidden.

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

### 2. The event — frozen field list (C2, §4a of `docs/EVENT_SCHEMA_V2.md`)

Field names below are the frozen contract names (`flow_proto`,
`flow_state`, …), not the shorthand in the WS-R brief. All optional except
the 5-tuple. No payload field exists; `internal/flow` has a test that
greps its structs for payload-ish names and fails the build (§9).

Linux (conntrack), one closed flow:

```json
{"agent_id":"a1","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:00Z","schema_version":2,"flow_id":"9f2c1e…","src_ip":"10.0.0.5","src_port":51244,"dst_ip":"203.0.113.10","dst_port":443,"flow_proto":"tcp","direction":"outbound","flow_state":"closed","flow_bytes":4096,"flow_packets":12,"dns_qname":"example.com","flow_sensor":"conntrack","flow_truncated":false}
```

Windows (ETW), same shape, honest differences only (`flow_sensor`,
`owner_process` absent when the OS does not name it — absent, never `""`):

```json
{"agent_id":"a2","event_type":"NETWORK_FLOW","timestamp":"2026-12-13T10:00:01Z","schema_version":2,"flow_id":"b71d4a…","src_ip":"10.0.0.9","src_port":49812,"dst_ip":"198.51.100.7","dst_port":80,"flow_proto":"tcp","direction":"outbound","flow_state":"closed","flow_bytes":1024,"flow_packets":4,"flow_sensor":"etw","flow_truncated":false}
```

Direction derivation: `outbound` = local leg initiated here (conntrack
reply tuple absent / ETW send), `inbound` = remote-initiated to a local
tuple, `transit` = router profile only (both legs forwarded, neither
endpoint local), `unknown` = source cannot tell. Guessing is worse than
`unknown`; every source documents which of the four it can produce.

`owner_process`: Linux conntrack does not expose it → field absent.
Windows ETW may → present. AF_PACKET never → absent. A consumer reads
absence as "unknown", exactly as §4a states.

### 3. Flow table, state machine and timeouts

One bounded table per agent process. Entry lifecycle:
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
- **Contract cost — the one freeze consequence:** §4a's `flow_sensor`
  closed set is `conntrack | af_packet | etw | proc | unknown`. A
  collector flow labelled `unknown` loses its provenance. WS-NF therefore
  needs a **contract-change PR before its first code** (C2 post-freeze
  rule: WS-S + WS-A + WS-DT + WS-U in the same PR): add `netflow` to the
  `flow_sensor` set and one optional field `flow_exporter` (exporter IP
  or hostname, default absent). Until that PR lands, WS-NF code may be
  built behind the collector but must not emit `NETWORK_FLOW` rows.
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
agent does not own. The R2 struct grep test and the contract validator's
payload-field rejection are the enforcement points, not this paragraph.

### 10. Acceptance trace (design → task)

| Design section | Task it unblocks | Proof when implemented |
|---|---|---|
| §1–§2 | R2, R3 | 500 flows across NAT = 500 events, correct direction/counters; Windows parity corpus |
| §3, §5 | R2, R6 | table stays under cap; evicted/sampled counters move; 2× ceiling loadtest RSS flat |
| §4 | R4 | wildcard test domain resolves client→qname; 200 qname/s burst absorbed-or-counted |
| §6 | R5 | three tests, one per cap; watermark refusal; upload-once then expiry |
| §7 | R6 | CPU ≤5% + ingest p95 vs Wave 0 baseline |
| C11 + §5 | R7, R8 | dry-run prints exact invocation; apply blocks a test address; rollback byte-identical |
| §8 | WS-NF | contract PR first, then parser/ACL/dedup tests on captured v5/v9/IPFIX datagrams |

## evidence

Phase 1 verification (2026-12-13, this tree, local): Go `go test ./...`
all packages ok; Brain `pytest tests -q` 691 passed / 256 skipped
(environment-dependent skips); Kraken suite ok after installing its
declared `pyftpdlib==2.2.0` into `.venv315`; `check-contract.py` ALL PASS;
frontend lint+build ok; Docker stack rebuilt from this commit —
`api_smoke` ALL PASS authenticated; Playwright smoke+session 9 passed
against `https://aegis.local` (Caddy same-origin; host :8000 on this
machine belongs to an unrelated Nyx service, hence the `E2E_API_BASE`
override in `frontend/e2e/smoke.spec.ts`). `pages`/`users`/`kraken`/`sso`
specs were not run in this pass. Does not prove: bare-metal anything,
flow production (no producer exists yet), device enforcement.
