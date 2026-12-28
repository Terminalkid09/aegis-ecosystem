# Aegis Ecosystem 5.0.0 — draft release notes

Status: **DRAFT for gatekeeper approval (WS-D D7, 2026-12-17).** This file is
not the changelog and does not replace `CHANGELOG.md`; the gatekeeper writes
the final entries and approves the wording. It is drafted from the
`[Unreleased]` section of `CHANGELOG.md` plus the 5.0 workstream evidence that
has landed or is open in PRs at this date. Nothing here is a release
announcement.

## What is proven

- **Event contract and sensors:** `EVENT_SCHEMA_V2.md` is frozen with
  `KERNEL_MODULE_CHANGE` (no fabricated pid) and `NETWORK_FLOW` fields; the
  contract validator passes on Linux and Windows records. Evidence:
  [`benchmarks/5.0/sensor-inventory.md`](benchmarks/5.0/sensor-inventory.md),
  [`benchmarks/5.0/s2-windows-etw-burst.md`](benchmarks/5.0/s2-windows-etw-burst.md),
  [`EVENT_SCHEMA_V2.md`](EVENT_SCHEMA_V2.md).
- **Shared state and HA boundary:** Redis dedup across workers and the
  replica-loss drill are measured; the per-component shared/per-process table
  is closed. Evidence: [`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md),
  [`HA.md`](HA.md).
- **Agent idle cost:** the Windows lab host measured a lower mean and maximum
  idle CPU after the process-metadata cache change. Evidence:
  [`benchmarks/5.0/agent-idle-cpu.md`](benchmarks/5.0/agent-idle-cpu.md).
- **Flow capture design and limits:** frozen fields, caps, sampling, DNS
  qname-only rule and bounded capture-session design are recorded; the
  producer/device live runs remain named open. Evidence:
  [`benchmarks/5.0/flow-capture.md`](benchmarks/5.0/flow-capture.md).
- **UI:** design tokens defined once, raw-hex gate 0, 38 contrast pairs meet
  WCAG AA, largest gzip chunk 114.33 kB and local first-paint 344 ms -> 76 ms
  (same nginx/Chromium method). Evidence:
  [`benchmarks/5.0/ui-audit.md`](benchmarks/5.0/ui-audit.md) (WS-U PR #40).
- **Kraken backend:** three closed sensor profiles, closed scenario schema,
  scheduled retention with evidence protection, bounded metric labels,
  declared pagination and the native schema-v2 lab runtime/API/UI; Linux
  unit/integration suites pass. Evidence:
  [`benchmarks/5.0/kraken-lab.md`](benchmarks/5.0/kraken-lab.md).
- **UEBA:** a Redis-backed baseline engine, corpus exporter/evaluator and
  synthetic live pipeline probe produce explainable alerts without blocking
  events; this is lab evidence, not a production detection-rate claim.
  Evidence: [`benchmarks/5.0/ueba.md`](benchmarks/5.0/ueba.md).
- **Network policy:** nftables and dnsmasq providers have real evidence;
  pfsense and aws_sg are mocked contract tests; the Brain-side agent delivery
  and state machine are tested. Evidence:
  `docs/benchmarks/5.0/network-policy.md` (WS-N PR #37).
- **Detection quality on the lab corpus:** `lab-corpus-v1` is a labelled,
  lab-generated corpus with a checksum manifest (3 disjoint splits, 120 benign
  + 120 malicious + 24 malformed rows per split). AP-127 `--enforce` passes on
  all three splits: precision 0.9524, recall 1.0, FPR 0.05 (6 false positives
  per split, all benign lab network rows caught by `AEGIS-S014`). Evidence:
  [`benchmarks/5.0/detection-baseline.md`](benchmarks/5.0/detection-baseline.md)
  §DQ6, `docs/benchmarks/5.0/corpus/lab-v1/manifest.json` (plain path until
  PR #45 merges; WS-DT PR #45). This is a lab regression result, not a
  production rate.

## What is not proven

- Multi-host PostgreSQL/Redis failover and automatic failover; the HA overlay
  is proven only for the drilled same-host topology.
- Live device policy apply on enrolled Linux/Windows agents; no enrolled
  device was available for the N7/N8 runs.
- Live pfsense/AWS endpoints (contract tests only, mocked).
- Live packet capture from an enrolled agent; the Brain upload half and device
  command tests exist, the end-to-end capture is open.
- Bare-metal Linux eBPF, Windows Server live, macOS live, and OpenWrt router
  hardware runs.
- Production detection rate: no operator/pilot corpus with real provenance
  and checksum yet; the lab-generated corpus above is not a production claim.
- Real malware detonation (AP-126): the evidence validator exists, the
  authorized isolated lab and sample are operator inputs.
- Production signing: Authenticode/GPG/cosign identities are operator inputs;
  test-signed packages are not production signatures.
- The formal seven-day soak is deferred and not compressed; a short run is a
  smoke test only.
- The native Kraken lab is a local, loopback-only simulation of SSH/HTTP/
  Telnet/FTP banner and login exchanges. One run is active per process, an
  abrupt process exit loses in-memory run events, and a real isolated
  multi-host lab or malware detonation remains open.

## What needs an operator input

- Production Authenticode PFX/password and GPG key/key id (and cosign identity
  where applicable).
- A real operator/pilot labelled corpus with provenance for a production AP-127
  claim (the lab corpus is already checked in), and an authorized isolated
  lab/sample for AP-126.
- Real pfsense/AWS credentials and endpoints for live provider validation.
- Enrolled/elevated Linux and Windows agent hosts for live policy apply,
  capture sessions and reboot re-apply evidence.
- Managed PostgreSQL/Redis and a second host for the multi-host failure drill.
- A real Intune/GPO tenant for MDM validation.
- The seven-day soak window on the scheduled cycle.

## Changes from `CHANGELOG.md` `[Unreleased]` (draft summary)

### Added

- `KERNEL_MODULE_CHANGE` host-level event with `AEGIS-S022`, no fabricated pid,
  and contract/schema/timeline/rule-catalog evidence.
- Agent scan reports with per-host `ports[{port,state}]`, bounded reverse DNS,
  `hosts_total`/`truncated` and a 1 MiB cap.
- `docs/KERNEL_AND_DRIVERS.md` coverage of `kernel_profile`, `sensor_mode` and
  the module poller limits.
- `scripts/generate_signing_keys.py` for operator signing material and
  preflight verification.
- `docker-compose.ha.yml` Redis replica and `scripts/redis_ha_drill.py` for
  shared-state drills.
- 5.0 workstream deliverables: network policy and bounded capture (WS-N
  #37/#42), honeytokens (WS-H #38/#43), Kraken profiles/scenarios/retention
  (WS-K #39 + compose `SENSOR_PROFILE` #46), UI tokens/keyboard/lazy routes and
  VaultX/ReleaseTour removal (WS-U #40/#44), docs map/architecture/diagrams/
  runbooks/release notes (WS-D #41), lab detection corpus and AP-127 lab
  reports (WS-DT #45).

### Changed

- Failed eBPF start reports `sensor_mode=fallback` with `last_error` and a
  counted failure; Windows reconciles ETW mode at heartbeat.
- Fleet/dashboard group agents by typology instead of a free-text `site`.
- Process metadata is cached per PID; the heartbeat no longer duplicates the
  host snapshot.
- Sensor telemetry uses the current event contract and the shared spool-backed
  outbox.

### Fixed

- Windows refused TCP ports classify as `closed` (Winsock errno handling).
- Redis event dedup treats any non-`True` `SET NX` reply as duplicate.
- Sensor/router profiles enroll through `/enroll/enroll`; endpoint URLs derive
  from the server URL without doubling `/api/v1`.
- `aegis-agent -check` exits 1 for missing server URL/malformed endpoint/missing
  explicit config and warns when the enrollment token is absent.
- `docker-compose.ha.yml` merges with the base file again.
- Activity Stream reports `n/a` for missing CPU/RAM; Host Telemetry uses the
  sample time and deduplicates replayed events.
- Guard spool replay no longer re-sends from the head on every flush.
- VS Code/IDE child-process false positives are suppressed by the context
  check; alert reopen clears pattern suppression.

## Not allowed in 5.0 material

No "exactly-once", no production detection rate without the corpus checksum,
no "false positives reduced by X%" without a labelled negative corpus, no
"full sensor coverage" without OS/kernel, no "network containment certified",
no "deep packet inspection"/"TLS inspection", no "forensic-grade capture", no
"HA proven" beyond the drilled topology, no "no event is ever lost" beyond the
declared spool cap, and no "production signing" without the operator
identities. See `docs/PLAN_5.0.md` §"What 5.0 will not claim" and
[`RELEASE_POLICY.md`](RELEASE_POLICY.md).
