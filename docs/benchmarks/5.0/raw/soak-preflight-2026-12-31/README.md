# Soak preflight 1 h — raw evidence (2026-12-31)

VM: disposable copy `aegis-gate-rc3.qcow2` booted under QEMU/KVM inside WSL2
Ubuntu 24.04 (6 vCPU, 4 GiB: guest Ubuntu 24.04.5, kernel
`6.8.0-155-generic`, 3.8 GiB visible RAM, 89 GiB free). The original
`aegis-gate.qcow2` (with snapshot `pre-rc2-20261228`) was not modified.
RC tree from HEAD `1be772b` was copied with `git archive HEAD`; old stack and
volumes were removed on the copy; `.env` and `docker-compose.gate.yml` were
preserved. Six containers were rebuilt/started in the VM: `aegis-brain`
`d69905532d1b` (228 MB), `aegis-frontend` `b43cf0ab5f1d` (31 MB), `aegis-dnsmasq`
`a3b7a6bb7031` (3.83 MB), `postgres:16-alpine`, `redis:7-alpine`,
`caddy:2-alpine`. Compose override for the 4 GiB/6 vCPU guest:
`AEGIS_BRAIN_CPUS=3 AEGIS_BRAIN_MEM_LIMIT=1g BRAIN_WORKERS=2`.
`/health/ready` returned `status=ready`; Alembic `0034`. Read-only environment
snapshot in [`environment.txt`](environment.txt).

Command (inside the VM as root, so `docker stats` is available):

```bash
sudo -n python3 /opt/aegis/scripts/soak_7d.py --agents 20 --duration 1h \
  --sample-interval 300 --base http://127.0.0.1:8000 \
  --out-dir /opt/aegis/soak-7d \
  --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
  --require-docker --tag <tag>
```

## Attempt 1 — `2026-12-31-preflight-rc3` (FAILED)

Files in `failed-rc3/`: JSONL, JSON report, `preflight.out`, `preflight.exit`
(1), `vm-state.txt`.

- Window 2026-12-31T17:56:04Z → 18:56:07Z, elapsed 3602.2 s, 12 samples,
  continuity gaps `[]`, lost_before/lost_after 0, enroll_fail 0, duplicates 0,
  heartbeat 24767, reports 24767, accepted 24763.
- **errors 15**, **health_failures 1**; failures:
  `["HTTP errors: 15", "readiness failures: 1"]`; `passed=false`, exit 1.
- The failed health sample at `18:16:37Z` has no `/health/ready` access log
  line; the 15 agent HTTP errors occur between the samples at 18:21:49Z and
  18:26:52Z. Brain logged no non-200 application responses after startup
  enroll 429 retries (`enroll_fail=0`); container `Restarts=0`,
  `OOMKilled=false`; PostgreSQL/Redis logs healthy; `lost_delta=0`.
- Interpretation: transient client-side timeouts (10 s health timeout, 15 s
  agent HTTP timeout) with the server still healthy; the exact cause (host/VM
  scheduling or client/network path) was not conclusively isolated.
- RSS growth: Brain 30.0 MB, Postgres 31.07 MB, Redis 4.01 MB, others ≤ 0.04 MB.

## Attempt 2 — `2026-12-31-preflight-rc3b` (PASSED)

Files in `passed-rc3b/`: JSONL, JSON report, `preflight.out`, `preflight.exit`
(0), `vm-state.txt`.

- Window 2026-12-31T18:58:58Z → 19:59:00Z, elapsed 3601.8 s, 12 samples,
  continuity gaps `[]`, max_gap 0.0 s, **health_failures 0, errors 0,
  enroll_fail 0, duplicates 0**, lost_before/lost_after 0, heartbeat 28062,
  reports 28062, accepted 28062.
- RSS growth: Brain 14.9 MB, Postgres 0.3 MB, Redis 4.14 MB, Caddy 0.02 MB,
  frontend 0, dnsmasq 0.69 MB (limit 128 MB per container).
- `passed=true`, `failures=[]`, exit 0. After the run the Brain container
  showed `Restarts=0`, `OOMKilled=false`, `/health/ready` HTTP 200 ready.

## Limits

- A 1 h preflight is **not** the seven-day soak. The 7-day run
  `2026-12-31-7d-rc3` was not started; the seven-day RC gate stays open.
- The host laptop suspended after attempt 2 finished (resumed
  2027-01-01T09:26Z), confirming that a 7-day run needs a dedicated
  always-awake host.
- One disposable VM copy under WSL2; the original VM and its snapshot were not
  modified and the copy was powered off after evidence collection.
