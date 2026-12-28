# W3 WSL multi-host failover drill — raw evidence (2026-12-23)

Host: Windows 10.0.26300.10253, WSL 2.6.3.0, kernel 6.6.87.2-1, distro
Ubuntu (shared WSL2 kernel). Two isolated Linux network namespaces on a
private bridge inside WSL:

- `w3host-a`: `172.28.10.11/24` — PostgreSQL 19 primary, Redis 7 master,
  Sentinel 1, Brain A.
- `w3host-b`: `172.28.10.12/24` — PostgreSQL 19 streaming standby, Redis 7
  replica, Sentinel 2 and 3, Brain B.
- VIPs: PostgreSQL `172.28.10.100`, Redis `172.28.10.101`.
- Brain replicas were started from a temporary venv with the repository
  `aegis-brain/requirements.txt` (copied source without local `.env`), one
  worker each, behind the shared VIPs.

Command (inside WSL Ubuntu as root, from the repository mounted at
`/mnt/c/Users/ilysm/desktop/github/aegis-ecosystem`):

```bash
python3 -m venv /tmp/aegis-w3-venv
cp -a /mnt/c/Users/ilysm/desktop/github/aegis-ecosystem/aegis-brain /tmp/w3-aegis-brain
rm -f /tmp/w3-aegis-brain/.env
/tmp/aegis-w3-venv/bin/pip install -q -r /tmp/w3-aegis-brain/requirements.txt
W3_EVIDENCE_DIR=/mnt/c/Users/ilysm/desktop/github/aegis-ecosystem/dist/drills/w3-multihost-2026-12-23 \
  bash scripts/tests/wsl_multihost_failover_drill.sh
```

The wrapper invokes the product drill `scripts/multi_host_failure_drill.sh
--yes` and simulates the external operator failover when the drill prints its
trigger prompt. Exit status: **0** (`W3_WSL_MULTIHOST_DRILL_PASS`).

Measured results:

- `multihost-failover.json`: `passed=true`, `brain_urls=2`,
  `pg_members_configured=true`, `redis_sentinels_configured=true`,
  `pg_before="primary replica"` -> `pg_after="unknown primary"`,
  `redis_master_before="172.28.10.11:6379"` ->
  `redis_master_after="172.28.10.12:6379"`, `lost_before=0` ->
  `lost_after=0`, `triggered_by="external_operator"`.
- `failover-trigger.log`: failover start `10:29:11Z`, both Brain endpoints
  JSON-ready at `10:29:14Z` (`rto_seconds=3`), Redis Sentinel promoted B at
  `11:29:14.404` local time (`+switch-master` in `sentinel-b1.log`).
- `post-failover.txt`: PostgreSQL VIP writable (`primary`), Redis VIP and
  promoted node return the pre-failover probe; PostgreSQL probe row 1 survived,
  new row 2 written; both Brain `/health/ready` JSON `status=ready`;
  `aegis_events_lost_total` still 0 on both.
- `restore-check.json` / `restore-check.txt` / `host-restore.txt`: addresses,
  routes, `/etc` files, `.wslconfig` hashes and cleanup checks all true;
  namespaces/temporary bridge/veth and `/tmp/aegis-w3-run-*` removed; `.wslconfig`
  was not modified (pre-drill backup hash matched).

Files:

- `multihost-failover.json` — product drill evidence JSON.
- `drill.out`, `readiness-before.txt`, `post-failover.txt`,
  `failover-trigger.log` — before/after state and trigger timeline.
- `topology.txt`, `before.env.txt` — netns inodes, addresses/routes, kernel.
- `brain-a.log`, `brain-b.log`, `pg-a.log`, `pg-b.log`, `redis-a.log`,
  `redis-b.log`, `sentinel-a1.log`, `sentinel-b1.log`, `sentinel-b2.log`.
- `restore-check.json`, `restore-check.txt`, `host-restore.txt` — exact restore
  verification on the WSL host and comparisons with the pre-drill backup.

Limits: two network namespaces share one WSL2 kernel and host; this is not a
second physical host, not a managed service, not a kernel/power failure and
not a network-partition test. No production TLS/mTLS. Ephemeral lab passwords
were generated at runtime and are not present in these files. The `Killed`
job-status lines in `failover-trigger.log` are shell diagnostics from cleanup;
the trigger and drill checks finished before cleanup.
