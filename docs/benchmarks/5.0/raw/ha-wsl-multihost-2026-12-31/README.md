# HA WSL failover drill — raw evidence (2026-12-31)

Re-run of the product failover drill on the current tree (HEAD `1be772b` plus
uncommitted docs/raw only), with the same WSL2 two-network-namespace topology
as the 2026-12-23 evidence (`docs/benchmarks/5.0/raw/w3-multihost-2026-12-23/`).

Host: Windows 11, WSL2 Ubuntu, kernel `6.6.87.2-microsoft-standard-WSL2`.
No second Linux VM/host was configured for the drill; the WSL VM
`aegis-gate-rc3` was running the unrelated 1 h soak preflight.

Command (inside WSL Ubuntu as root, from the repository root):

```bash
cp -a aegis-brain /tmp/w3-aegis-brain && rm -f /tmp/w3-aegis-brain/.env
python3 -m venv /tmp/aegis-w3-venv
/tmp/aegis-w3-venv/bin/pip install -q -r /tmp/w3-aegis-brain/requirements.txt
W3_EVIDENCE_DIR=docs/benchmarks/5.0/raw/ha-wsl-multihost-2026-12-31 \
  bash scripts/tests/wsl_multihost_failover_drill.sh
```

Result: **exit 0** (`W3_WSL_MULTIHOST_DRILL_PASS`), measured at
`2026-12-31T17:57:20Z`:

- PostgreSQL 19 primary `172.28.10.11` stopped and standby promoted through
  VIP `172.28.10.100`; before `primary replica`, after `unknown primary`;
  probe row 1 survived, row 2 written after failover.
- Redis master `172.28.10.11:6379` killed; Sentinel quorum promoted
  `172.28.10.12:6379`; VIP `172.28.10.101` probe key survived and post-failover
  writes/reads returned OK.
- Both Brain replicas returned `/health/ready` JSON `status=ready` after the
  VIP move; `aegis_events_lost_total` stayed 0 on both;
  `multihost-failover.json` has `passed=true`, `lost_before=0`,
  `lost_after=0`, `triggered_by=external_operator`.
- Exact-restore check files are included; all restore booleans are in
  `restore-check.txt`/`.json`. The `Killed` lines in `console.txt` are shell
  diagnostics from cleanup, after the drill passed.

Files: `multihost-failover.json`, `restore-check.json`, `restore-check.txt`,
`console.txt`, `runtime/` (topology, readiness, post-failover, failover trigger
and service logs).

Limits: two network namespaces share one WSL2 kernel and one physical host.
This is **not** a second VM with an independent kernel, not a second physical
host, not a managed service, and not a kernel/power/network-partition test.
The HA/K8s gate stays open.
