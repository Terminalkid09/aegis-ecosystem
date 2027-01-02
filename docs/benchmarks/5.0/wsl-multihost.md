# WSL two-namespace multi-host failover drill

Date: 2026-12-23. Branch: `5.0/integration-w3-w4`. Host: WSL Ubuntu on
Windows 10.0.26300.10253, WSL 2.6.3.0, kernel 6.6.87.2-1 (x86_64).

## What was proven

Two isolated Linux network namespaces (`w3host-a` `172.28.10.11` and
`w3host-b` `172.28.10.12`, separate netns inodes) ran the real product
components on a private WSL bridge:

- PostgreSQL 19.0 primary on A and streaming standby on B, with a shared
  PostgreSQL VIP `172.28.10.100`.
- Redis 7.0.15 master on A, replica on B, and three real Sentinels
  (A:26379, B:26379, B:26380, quorum 2), with a shared Redis VIP
  `172.28.10.101`.
- Two real Aegis Brain replicas (one per namespace), started from a temporary
  venv with the repository `requirements.txt` (FastAPI 0.162.7, SQLAlchemy
  2.1.8, asyncpg 0.32.0, redis 8.1.0, uvicorn 0.54.0, pydantic 2.14.3), each
  one worker, through the two VIPs.

The external operator trigger stopped the PostgreSQL primary abruptly,
promoted the standby, killed the Redis master, waited for Sentinel failover,
and moved both VIPs. The run passed the product drill
`scripts/multi_host_failure_drill.sh --yes` (exit 0):

| Check | Result |
|---|---|
| Drill evidence | `passed=true`, `brain_urls=2`, `pg_members_configured=true`, `redis_sentinels_configured=true` |
| PostgreSQL roles | `primary replica` -> `unknown primary` (A stopped, B promoted) |
| Redis Sentinel master | `172.28.10.11:6379` -> `172.28.10.12:6379` (`+odown`, `+switch-master` 11:29:14.404 local) |
| Brain readiness | Both replicas JSON `status=ready` before and after; writable PostgreSQL VIP and Redis VIP returned `PONG`/writes |
| Lost events | `aegis_events_lost_total` 0 before and 0 after on both replicas |
| Probe RPO | PostgreSQL probe row 1 and Redis probe key `w3:repl-probe` survived; `rpo_probe_loss=0` |
| Observed RTO | `failover_start=10:29:11Z` -> both Brains JSON-ready `10:29:14Z` = **3 s** (script-level, not a production SLA; the drill's 20 s poll interval detected the role change at `10:29:29Z`) |
| Post-failover writes | New PostgreSQL row 2 and Redis key `w3:after-failover` succeeded through the VIPs |
| Exact restore | `restore-check.json`: addresses/routes/`/etc` files/`.wslconfig` restored, namespaces and temp links removed, all `true`; `.wslconfig` hash matched before/after; no `/tmp/aegis-w3-run-*` left |

Brain logs record the expected transient errors during the 3 s switchover
(`Connect call failed ('172.28.10.100', 5432)` and Redis consumer connection
lost), then recovery to healthy database/Redis checks without a lost-event
counter increase.

## Rerun 2026-12-31 (branch `5.0/par-agents-network`)

The same drill was rerun cleanly after the concurrent kind cluster that had
changed WSL bridge/routes during the first attempt was deleted. Result:
`W3_EXIT=0`, `W3_WSL_MULTIHOST_DRILL_PASS`; evidence in
[`raw/w3-multihost-20261231/`](raw/w3-multihost-20261231/):

- `multihost-failover.json`: `passed=true`, `triggered_by=external_operator`,
  `brain_urls=2`, `pg_members_configured=true`,
  `redis_sentinels_configured=true`, `pg_before=primary replica` ->
  `pg_after=unknown primary`, Redis master `172.28.10.11:6379` ->
  `172.28.10.12:6379`, `lost_before=0`, `lost_after=0`.
- `restore-check.json`: `addresses_restored`, `routes_restored`,
  `etc_files_restored`, `wslconfig_restored`, `namespaces_removed` and
  `temp_links_removed` are all `true`.

The first attempt against the same tree (while a kind cluster was changing
the WSL bridge/routes) failed the restore check and was discarded; this clean
run was done with the kind cluster deleted and no other network mutation in
parallel. Limits remain those in "Does not prove".

## Changes

- Added `scripts/tests/wsl_multihost_failover_drill.sh`: builds the two
  namespaces, real PostgreSQL streaming pair, Redis master/replica/Sentinels,
  two native Brain replicas, runs the existing product drill with an external
  failover trigger, checks post-failover writes and restore state, and cleans
  up in a trap. It refuses to run if its namespace/link names already exist
  and does not modify `.wslconfig`.
- Hardened `scripts/multi_host_failure_drill.sh`: `/health/ready` is accepted
  only when the JSON status is `ready`, not merely when HTTP returns 200
  (Brain returns 200 with `status=not_ready` when a critical check fails). A
  local stub returning HTTP 200 `{"status":"not_ready"}` was rejected before
  the trigger prompt; a stub returning `ready` passed the readiness gate and
  reached the trigger wait.

## Reproduce

Requirements inside WSL Ubuntu: root, PostgreSQL 19 binaries in
`/usr/lib/postgresql/19/bin`, `redis-server`, `redis-cli`, `psql`,
`curl`, `jq`, `runuser`, `openssl`, plus a temporary Brain venv/source copy:

```bash
python3 -m venv /tmp/aegis-w3-venv
cp -a /mnt/c/Users/ilysm/desktop/github/aegis-ecosystem/aegis-brain /tmp/w3-aegis-brain
rm -f /tmp/w3-aegis-brain/.env
/tmp/aegis-w3-venv/bin/pip install -q -r /tmp/w3-aegis-brain/requirements.txt
W3_EVIDENCE_DIR=/mnt/c/Users/ilysm/desktop/github/aegis-ecosystem/dist/drills/w3-multihost-2026-12-23 \
  bash scripts/tests/wsl_multihost_failover_drill.sh
```

Evidence: [`raw/w3-multihost-2026-12-23/`](raw/w3-multihost-2026-12-23/README.md),
including `multihost-failover.json`, `drill.out`, `failover-trigger.log`,
`post-failover.txt`, `restore-check.json`, `host-restore.txt`, and component
logs. Temporary venv/source copies and the ignored pre-drill backup were
removed after verification.

## Does not prove

- **Not two physical hosts.** The two namespaces share one WSL2 kernel,
  hostname and disk; a kernel panic, Windows/WSL shutdown or disk failure
  affects both. No `.wslconfig` or distro networking was changed; separation is
  via network namespaces and temporary bridge/veth inside Ubuntu.
- Not a packet-loss/latency/partition test (no `tc`/iptables fault injection)
  and not a whole-node or disk failure test; only the PostgreSQL primary
  process was stopped and the Redis master process killed.
- PostgreSQL promotion was performed by the external trigger, not by Patroni
  or a managed service; Redis failover was real Sentinel automatic failover
  with quorum 2. No managed cloud PostgreSQL/Redis, PgBouncer, TLS/mTLS or
  production credentials were used (Brain endpoints were HTTP on the isolated
  bridge).
- RTO/RPO are local probe observations for this run, not production service
  levels; no sustained ingest load was running during failover, no backup
  restore was repeated here, and WebSocket single-replica limits are unchanged.
- This does not close the managed-service / independent-second-host operator
  input in P6; it proves the failover drill path and recovery sequence on
  isolated WSL network namespaces.
