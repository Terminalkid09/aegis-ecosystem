# Production validation — internal tests, soak, DR, HA and AP-126/127

Status: 2026-12-16 (WS-D D2/D4). This document states **what the repository can
prove and what remains an operator input**. Measured numbers live in
[`benchmarks/5.0/index.md`](benchmarks/5.0/index.md) and the evidence files it
lists; this page links to them instead of restating them. The 4.3 release gate
is historical and lives in [`RELEASE_GATE_4.3.md`](RELEASE_GATE_4.3.md).

> **The soak is an internal test harness, not a product component.** It is not
> shipped in the MSI, the agent deb or the server packages; a customer never
> runs it and it is not a prerequisite for a customer installation.

## Evidence index (5.0)

| Claim area | Evidence file | What it proves |
|---|---|---|
| Baseline sizes and bundle | [`benchmarks/5.0/baseline.md`](benchmarks/5.0/baseline.md) | Image/DB/bundle baseline measured on the lab stack; rows marked `not measured` stay open |
| Shared state and HA | [`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md), [`benchmarks/5.0/raw/redis-ha-drill.json`](benchmarks/5.0/raw/redis-ha-drill.json), [`HA.md`](HA.md) | Redis dedup across workers, replica-loss drill, per-component shared/per-process table |
| WSL multi-host failover drill | [`benchmarks/5.0/wsl-multihost.md`](benchmarks/5.0/wsl-multihost.md), [`raw/w3-multihost-2026-12-23/`](benchmarks/5.0/raw/w3-multihost-2026-12-23/README.md) | Two isolated WSL network namespaces with real PostgreSQL 19 streaming pair, Redis 7 master/replica + 3 Sentinels, two native Brain replicas and VIPs: external PG promote + Redis Sentinel failover, both Brains JSON-ready, lost/probe loss 0, 3 s script-level RTO, exact network restore; same WSL2 kernel, not independent physical hosts |
| Sensor inventory and modes | [`benchmarks/5.0/sensor-inventory.md`](benchmarks/5.0/sensor-inventory.md), [`benchmarks/5.0/s2-windows-etw-burst.md`](benchmarks/5.0/s2-windows-etw-burst.md) | Per-file sensor costs, ETW burst, explicit fallback modes |
| Flow capture design and limits | [`benchmarks/5.0/flow-capture.md`](benchmarks/5.0/flow-capture.md) | Frozen `NETWORK_FLOW` fields, caps, sampling and capture-session bounds; design and phase-1 evidence |
| Router profile | [`benchmarks/5.0/router.md`](benchmarks/5.0/router.md) | Cross-build matrix and declared spool/flow budgets; hardware runs are named open |
| Agent idle cost | [`benchmarks/5.0/agent-idle-cpu.md`](benchmarks/5.0/agent-idle-cpu.md) | Before/after idle CPU on the lab Windows host |
| UI audit and bundle | [`benchmarks/5.0/ui-audit.md`](benchmarks/5.0/ui-audit.md) | Screen inventory, token/contrast gate, bundle and first-paint before/after |
| Legacy references | [`benchmarks/5.0/legacy-references.md`](benchmarks/5.0/legacy-references.md) | Burn-down inventory for removed legacy paths |
| Network policy | `docs/benchmarks/5.0/network-policy.md` (lands with WS-N PR #37) | Provider evidence; mocked providers are labelled mocked, live device apply is open |
| Kraken lab | `docs/benchmarks/5.0/kraken-lab.md` (lands with WS-K PR #39) | Single-host scenario/profile evidence; multi-host lab is design-only |

## 7-day soak — deferred to the next Aegis feature cycle

Decision (2026-11-22, recorded in [`PLAN_5.0.md`](PLAN_5.0.md)): **4.3.0 does
not wait for a new seven-day soak.** The v4.0.0 soak passed and the 4.3 delta
was accepted for the controlled pilot. The 4.3 sample was a harness smoke test,
not a completed soak, and is not release evidence.

The soak moves to the next Aegis feature cycle, after the firewall/DNS policy
work and the sensor, telemetry and process improvements. The sequence is:

1. run the seven-day Aegis soak on that feature set;
2. release the Aegis changes;
3. run the seven-day Kraken soak;
4. release the Kraken changes.

The harness remains internal: `scripts/soak_7d.py` is not shipped in the MSI,
the agent deb or the server packages, a customer never runs it, and it is not a
4.3 release gate or a customer prerequisite. It is a duration test for leaks,
queues, retries and nightly jobs; a short run is a smoke test, and the
seven-day duration is not compressed when the test is scheduled. The two soak
modes are documented in [`OPERATIONS.md`](OPERATIONS.md) §13 and
[`PILOT_RUNBOOK.md`](PILOT_RUNBOOK.md) §12.

## Backup/restore drill

`scripts/test-restore.sh` proves an encrypted PostgreSQL dump restores into a
disposable database. `scripts/dr_drill.sh` adds the PKI and artifact bundle and
writes evidence:

```bash
BACKUP_PASSPHRASE='...' ./scripts/dr_drill.sh
# PKI only (no psql):
./scripts/dr_drill.sh --skip-db
```

The drill never restores into the live database or live PKI volume. The PKI
part uses a harmless fixture to prove archive → GPG decrypt → extract; an
operator drill should set `PKI_SRC`/`ARTIFACTS_SRC` to a copy of the live
volumes and inspect the restored CA subject/dates. The real gate is a restore
of the operator's actual encrypted backup, followed by a service start and a
readiness check. The output is `dist/drills/dr-*.json`.

## HA and multi-host failure

The same-host HA overlay gives two Brain replicas (and, on the 4.3 tree, two
Link replicas; 5.0 removes Link via WS-L). The guarded drill kills one Brain
replica and requires readiness to recover:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
  -f docker-compose.ha.yml up -d --scale aegis-brain=2
./scripts/ha_failure_drill.sh --yes
```

It records `postgres_failover: NOT_TESTED_SINGLE_HOST` and the same for Redis.
That is deliberate: `aegis-postgres` and `aegis-redis` are single instances in
Compose. A true multi-host failure test needs managed PostgreSQL with a replica
and Redis Sentinel/Cluster (or Patroni) and a second host; see [`HA.md`](HA.md).
The script must not be reported as a multi-host pass. The 2026-12-13 WS-A pass
did not re-run the full two-replica kill drill; the 2026-12-05 Redis drill in
[`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md) is the
measured shared-state evidence.

When those services exist, use the external-trigger harness instead:

```bash
BRAIN_URLS=https://brain-a.example,https://brain-b.example \
PG_MEMBERS='postgresql://...@pg-a/aegis,postgresql://...@pg-b/aegis' \
REDIS_SENTINELS='sentinel-a:26379,sentinel-b:26379' \
  ./scripts/multi_host_failure_drill.sh --yes
# Trigger the managed failover in another terminal when prompted.
```

It observes a real PostgreSQL role change and/or Redis master change, requires
all Brain URLs to return HTTP 200 with JSON `status=ready` (not just HTTP 200,
which can carry `status=not_ready`), and fails if the lost-event counter
increases or the JSON status is not ready. It does not trigger the failover
itself. If no external infrastructure is provided, this gate is **not
executed**, not passed.

Executed 2026-12-23 on two isolated WSL network namespaces (same WSL2 kernel):
`scripts/tests/wsl_multihost_failover_drill.sh` ran real PostgreSQL 19
primary/streaming standby, Redis 7 master/replica with three Sentinels and two
native Brain replicas behind VIPs; the external trigger stopped/promoted
PostgreSQL, killed Redis master for Sentinel promotion and moved VIPs. The
product drill passed: PG `primary replica` -> `unknown primary`, Redis master
`172.28.10.11:6379` -> `172.28.10.12:6379`, both Brains returned JSON `ready`,
`aegis_events_lost_total` 0 -> 0, probe loss 0, post-failover writes on both
VIPs, observed script-level RTO 3 s. Cleanup verified addresses, routes, `/etc`
files and `.wslconfig` hashes unchanged and no temp namespaces/links left.
Evidence: [`benchmarks/5.0/wsl-multihost.md`](benchmarks/5.0/wsl-multihost.md) and
[`raw/w3-multihost-2026-12-23/`](benchmarks/5.0/raw/w3-multihost-2026-12-23/README.md).
This does not prove independent physical hosts, managed services, node power
failure, network partition, production TLS/mTLS or a production RTO/RPO SLA;
the two namespaces share one kernel. That operator input stays open.

## AP-126 — authorized detonation evidence

`scripts/test_sandbox_isolation.py` proves isolation with a harmless probe.
A real AP-126 result needs the operator's authorized sample, an isolated
VM/lab with a snapshot and verified restore, a kill switch, no public network,
and a process tree. `scripts/ap126_evidence.py` validates that evidence:

```bash
python scripts/ap126_evidence.py evidence.json --sample sample.bin --enforce
```

It rejects synthetic/incomplete evidence: missing snapshot restore, network
egress, no kill switch, expired authorization, wrong sample SHA-256. It does
not execute malware and cannot create the lab. Do not detonate malware on a
developer host or in the normal Docker Compose stack.

## AP-127 — real labelled corpus

`scripts/detection_quality_corpus.py` is the engine gate; its defaults are a
conservative recall/FPR threshold defined in that script. The missing input is
a frozen, labelled corpus with provenance, not another fixture. Run it against
the operator's corpus and retain the JSON with `corpus_sha256`:

```bash
PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py \
  real-corpus.jsonl --json-out dist/ap127.json --enforce
```

A synthetic corpus is an engine regression test only. It is not a production
detection-quality claim; any production rate must carry the corpus checksum
(see `docs/PLAN_5.0.md` §"What 5.0 will not claim").

## Signing and MDM

Production Authenticode, GPG and cosign identities are operator secrets and are
not in this repository. The paths exist:

- `.github/workflows/packaging.yml` → `production_signing=true` uses the
  protected `production-signing` environment and fails if the PFX/GPG secrets
  are absent;
- `.github/workflows/ci.yml` signs `SHA256SUMS.txt` with cosign keyless OIDC on
  a tag;
- [`RELEASE_SIGNING.md`](RELEASE_SIGNING.md) documents verification;
- `deploy/mdm/` contains Intune/GPO install, detect, uninstall and local
  validation scripts.

`deploy/mdm/Validate-Aegis.ps1` deliberately reports
`tenant_validation: "not_performed"`. A real Intune/GPO tenant must still prove
assignment, policy propagation and a clean-host lifecycle. The local scripts
reject a test-signed MSI and leave the service stopped when no token is
provided.

## Lab — what is and is not implemented

`deploy/kraken-lab/` starts three independent Kraken sensor containers and
`scripts/kraken_lab_multihost.py` probes each SSH/HTTP listener and writes
evidence. It is a **single-host simulation**: shared Docker engine/kernel, no
network partition, no source-IP preservation, no scheduler failover. The
evidence says `true_multi_host: false`. A real multi-host lab still needs
separate hosts and an orchestrator; the multi-host design is in
`docs/benchmarks/5.0/kraken-lab.md` (WS-K PR #39) and is not implemented.

## Operator choices and external inputs

These are deliberate boundaries, not hidden defaults:

- **No secret is generated or stored by the repository.** A production
  Authenticode PFX, GPG key and cosign identity come from the operator; a local
  run without them is test-only.
- **No malware is executed on a developer host.** AP-126 needs a written
  authorization, an isolated VM/lab, a snapshot, a verified restore and a kill
  switch. `scripts/ap126_evidence.py` validates the evidence; it does not
  create the lab.
- **AP-127 needs a frozen labelled corpus with provenance.** A synthetic fixture
  is an engine regression test only. The output must retain `corpus_sha256`.
- **Soak agents are internal test records.** `soak-*` agents remain in the
  pilot database unless the operator uses a disposable database or removes them
  by the normal retention process.
- **When scheduled, the seven-day duration is not compressed.** A shorter run
  may be a smoke test, but it is not the soak evidence. This is an internal test
  boundary, not a customer requirement.
- **No automatic failover is triggered by the product harness.** The multi-host
  drill waits for the operator's managed-service failover; without that external
  action it fails. The WSL test wrapper simulates that external operator on
  isolated namespaces inside the test script; it is not part of the product
  harness.
- **MDM scripts are optional wrappers around the MSI.** They require a real
  Intune/GPO tenant for assignment and policy evidence; the local validator
  reports `tenant_validation: "not_performed"`.

## Acceptance matrix

| Gate | Executable now | Still needs operator input |
|---|---|---|
| 7-day soak (deferred) | `scripts/soak_7d.py` with sleep guard and gap detection | not a 4.3 gate; scheduled in the next Aegis cycle after firewall/DNS and sensor/telemetry/process work |
| Encrypted DB restore | `scripts/test-restore.sh` | real backup and retention policy |
| Encrypted DB+PKI drill | `scripts/dr_drill.sh` | live-volume copy and CA inspection |
| Same-host replica loss | `scripts/ha_failure_drill.sh` | HA overlay running |
| Multi-host PG/Redis failover | `scripts/multi_host_failure_drill.sh` + `scripts/tests/wsl_multihost_failover_drill.sh` (two WSL namespaces, real PG 19/Redis 7/2 Brain replicas, 2026-12-23 passed) | independent physical second host, managed services and production TLS/credentials (shared WSL2 kernel is a limit) |
| AP-126 | evidence validator | authorized sample and isolated lab |
| AP-127 | corpus runner | real labelled corpus |
| Production signatures | CI jobs | certificate/GPG/cosign identity |
| MDM/Intune/GPO | templates and local validation | real tenant and clean managed host |
| Multi-node Kraken lab | 3-container simulation | true separate hosts and network zones |

No row marked "still needs" is claimed as PASS by this repository.

## Not allowed claims

Per [`RELEASE_POLICY.md`](RELEASE_POLICY.md) and `docs/PLAN_5.0.md`: no
"exactly-once", no production detection rate without the corpus checksum, no
"HA proven" beyond the drilled topology, no "network containment certified",
no "deep packet inspection"/"TLS inspection", no "forensic-grade capture", and
no "production signing" without the operator's identities.
