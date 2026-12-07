# WS-R — Flow visibility and on-device enforcement

Role: network/systems engineer with Go and netfilter experience. Branch prefix
`5.0/ws-r-`. **Wave 1** — not Wave 2 — because the flow event has to be inside
the C2 freeze: an event kind added after the freeze rebuilds the timeline twice.

Owns (new packages only): `aegis-agent/internal/flow/**`,
`aegis-agent/internal/capture/**`, `aegis-agent/internal/policyapply/**`, plus
the single evidence file `docs/benchmarks/5.0/flow-capture.md` (C9).
Must not touch: `aegis-brain/**` (the rule store and the brain-side provider are
**WS-N**), the WS-S sensor packages, `internal/config/config.go` (by appointment),
compose files and route registration (gatekeeper).

Read `docs/PLAN_5.0/CONTRACTS.md` — C2 (the freeze this stream must land inside),
C3 (counters), C5 (wire), C8 (no secrets in `argv`), C9, and the new **C11**
(policy command wire).

---

## Why this stream exists, in one paragraph

On 2026-11-28 the plan said what an agent on a router can actually see, and the
answer was: nothing. eBPF and auditd observe **local processes**; a packet that
enters `eth0` and leaves `eth1` produces no syscall on the router, so transit
traffic is invisible by construction. The only flow data in the code today is a
telemetry snapshot of at most 50 connections read from `/proc/net/tcp`
(`internal/telemetry/gopsutil.go:62-84`) — the connections *of that host*.
Meanwhile WS-N can write a firewall rule but applies it on the host that runs
the Brain (`WS-N-network-visibility.md`, N2), which is not where a router's
traffic passes. WS-R closes both gaps: a real flow source per OS, and an applier
that runs on the device that owns the traffic.

## The decisions this brief implements (taken 2026-11-28)

1. **One binary.** The capture module lives in the Go agent behind a build tag
   and a config block, activated by the `router`/`sensor` profile. No second
   artefact to package, sign, update and monitor — that is the `aegis-link`
   mistake and it is not being repeated.
2. **Continuous capture is metadata only.** 5-tuple, direction, byte and packet
   counts, state, optional DNS qname, optional owning process. Never payload,
   never a content hash, never a decrypted TLS record.
3. **Full packets exist, but only as a bounded session.** An operator asks for
   one host, one duration, one size cap; the agent writes a pcap ring buffer,
   uploads it once and deletes it at expiry. Continuous full capture is out of
   scope and stays out: on a 128–256 MB router it fills the flash in minutes, and
   everywhere else it is a retention and privacy design nobody has written.
4. **Enforcement happens where the traffic is.** The brain decides, approves,
   expires and audits; the device applies. Both providers are in 5.0, and that
   includes endpoints — a Windows 11 or Linux laptop is a device like any other.

## R0 — Design before code

Write the design into `docs/benchmarks/5.0/flow-capture.md`, section `design`:
the data source on each OS and why, the flow state machine with per-protocol
timeouts, the exact field list of the flow event, every cap and what happens when
it is hit, the capture-session lifecycle, the retention rule, and the volume
budget per host profile. Show the emitted event as a literal JSON line, not a
description of one.

Acceptance: every cap has a number; every drop has a counter name; the pcap
session names its three caps (duration, bytes, packets), its expiry and who can
start it. No code in this task — R2 cannot be reviewed without it, and a wrong
capture loop is a router that stops routing.

## R1 — The flow event enters C2 before the freeze

The one filed appointment in this brief: `docs/EVENT_SCHEMA_V2.md` and
`internal/event/` are **WS-S**'s, so WS-S writes the table and you supply the
definitions, the defaults and the parity test — in the same wave, before
`schema: frozen` is appended to `STATUS.md`.

New event kind `NETWORK_FLOW`. Fields, all optional except the 5-tuple:

```
flow_id        stable hash of (5-tuple, start) — no UUID per packet
src_ip, src_port, dst_ip, dst_port, proto
direction      inbound | outbound | transit | unknown
state          new | established | closed | expired
bytes, packets counters as observed at close
owner_process  nullable; null means "unknown", never "" 
dns_qname      optional, only from R4
sensor         conntrack | af_packet | etw | proc | unknown
truncated      boolean, true when a cap shortened the record
```

Acceptance: a test emits one flow on Linux and one on Windows and both validate
against the schema; no field is required that an OS cannot fill; the parity test
runs in the `contract` CI job that `aegis-ebpf/check-contract.py` already owns
(extend it, do not add a second validator).

## R2 — Linux capture: conntrack first, AF_PACKET as fallback

- **Primary: conntrack events over netlink** (`NFNL_SUBSYS_CTNETLINK`). No packet
  copy, 5-tuple plus state plus counters, and it is the same view the firewall
  already has. Requires the conntrack module — absence is a declared degradation,
  not a silent zero.
- **Fallback: `AF_PACKET`** with a filter that reacts to new connections only, so
  a busy interface does not become a packet-per-event stream.
- **Bounded table**: declared entry count per profile (router small, server
  large), LRU eviction **counted**, aggregation window with one event per closed
  flow and a periodic update for long-lived ones. One event per flow, never one
  per packet — assert it.
- Timeouts per protocol: TCP closes on FIN/RST, UDP on idle, ICMP short. A flow
  that hits the timeout emits `state=expired`, not nothing.
- No payload field anywhere: a test greps the package's structs for payload-ish
  names and fails the build if one appears.

Acceptance: on a Linux host, 500 flows across a NAT boundary produce 500 events
with correct direction and byte counts, the table stays under its cap, and
`dropped` is zero at that rate. With the conntrack module unavailable, the
fallback reports `sensor=af_packet` and the heartbeat says so.

## R3 — Windows flow source: reuse ETW, do not add a stack

`aegis_etw.c` already emits `Microsoft-Windows-Kernel-Network` TcpIp 12 and the
Go side already maps `remote` into `NetworkFlows`
(`internal/guard/etw/etw.go:259`). Map that into the same `NETWORK_FLOW` event
with `sensor=etw`, complete the local leg from `GetExtendedTcpTable`, and where
the OS does not name the owner emit `unknown`.

Acceptance: the same test corpus produces the same event shape on Windows and
Linux (parity from R1), no Npcap, no driver, no new service. Document the fields
Windows cannot fill and why.

## R4 — DNS: qname only, and only where it is cheap

- Router with a managed resolver: read the `dnsmasq`/`Unbound` query source —
  client IP plus qname. No packet parsing, no payload.
- Endpoint: parse the DNS **header and question section** on 53/UDP only. Record
  the qname; do not store answers, TXT or HTTPS records.
- Correlate to the flow by 5-tuple inside a declared window; a qname with no flow
  is dropped and counted.
- Cap per host, counted, and a documented sampling rule above it.

Acceptance: a client resolving a wildcarded test domain appears as
`client → qname`; the event size stays bounded; a 200 qname/s burst is absorbed
or counted, never queued without limit.

## R5 — On-demand bounded packet capture (the only place packets are copied)

A **session**, not a mode. Lifecycle
`proposed → running → completed → expired`, with an actor, a reason and an audit
row on the brain.

- Three caps, whichever is reached first ends the capture: **duration ≤ 300 s**,
  **bytes ≤ 64 MB**, **packets ≤ 100 000**. Numbers are in `R0`'s design and in
  the config, not in code.
- Ring buffer in the spool directory; if the device is above its storage
  watermark the request is refused with the watermark in the error.
- One upload, then delete at expiry (default 7 days). A capture that is never
  collected still disappears.
- Never decrypted, never inspected for content, never a second copy on the Brain
  beyond the retention window. The evidence file says chain-of-custody is **not**
  claimed.

Acceptance: a session stops at each cap when that cap is reached first (three
tests); the file uploads once and is gone after expiry; a request on a device at
the watermark is refused; `capture_sessions_active` and `capture_bytes_written`
exist as metrics.

## R6 — The high-volume host budget

The operator's use case is an agent on a large server where a great deal of
traffic arrives. That is a budget, not a hope.

- Declared ceiling per profile: **2 000 new flows/s and 10 000 concurrent flows**
  on the server profile, at **≤5% CPU** and flat RSS over the formal soak.
- Adaptive sampling above the ceiling (1:N, N reported in the event and in a
  counter), never unbounded queueing.
- Batch emission: one request per N events or T milliseconds, whichever first;
  the spool write path measured in MB/s.
- Backpressure goes to the capture source: drop oldest, count it, log once per
  interval.

Acceptance: a generated load at 2× the ceiling leaves the agent alive, the RSS
flat, `dropped` and `sampled` both non-zero, and ingest p95 on the Brain no worse
than the W0 baseline (T8). Numbers into `docs/benchmarks/5.0/flow-capture.md`.

## R7 — Device applier, Linux (`nftables`)

Receives a policy command (C11), and applies it **locally**:

- Validate the payload against the closed schema; an unknown action is rejected,
  not ignored.
- `nft -c -f` (check) before any apply. A failed check leaves the live ruleset
  untouched.
- Fixed table and chain: `inet aegis`, with the `policy_id` in a rule comment so
  removal is surgical. **Never flush a table it does not own.**
- Report back the applied ruleset hash and the exact rule; the brain stores it,
  and a mismatch between decided and applied is a visible state, not a log line.
- Re-apply from the brain after a reboot or a reconnect, before declaring
  healthy. At boot with the brain unreachable: the operator's ruleset stays as it
  is and a counter says `policy_pending` — fail-open, counted, never silent.
- Expiry is the brain's decision; the device deletes on the rollback command and
  on TTL expiry if it can reach the brain, and reports what it could not.

Acceptance: on a real Linux host a dry-run prints the exact `nft` invocation; an
apply blocks a test address and a second host proves the block; rollback restores
the previous ruleset byte for byte; a hard reboot re-applies and reports the same
hash.

## R8 — Device applier, Windows (`advfirewall`)

- One rule per `policy_id`, in the group named `Aegis`, so removal is one cmdlet
  and never a group flush.
- `netsh advfirewall` built from arguments, never a shell string (C8 applies to
  command lines too: no secret, no user input concatenated).
- Verify with `Get-NetFirewallRule` and report the rule's identity back.
- **WFP is the better API and is not implemented in 5.0**: it needs a callout
  driver, and a driver is a different release with a different threat model. Say
  so in the docs instead of implying kernel enforcement.

Acceptance: a rule appears, blocks the test address, is verified by the report,
and is removed by policy id leaving the other Aegis rules intact.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh r`.
The flow package's own tests are in `go test ./internal/flow/...` and are part of
that target; a red there is yours and not WS-G's.

## Out of scope

Continuous full-packet capture, TLS decryption or any key material, payload
storage, a WFP callout driver, an Npcap dependency, NetFlow/IPFIX/sFlow ingestion
(the agent sees what the host sees — a collector is not this stream), any DPI
product claim, and any rule type beyond `block | allow | sinkhole` (WS-N owns the
model).
