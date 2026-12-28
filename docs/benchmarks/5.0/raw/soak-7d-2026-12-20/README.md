# Seven-day soak — attempt 2026-12-20-7d-rc (IN PROGRESS)

Status: **started, not finished**. The 7-day wall clock ends at
`2026-12-28T12:24:34Z`; no pass is claimed until the final report exists.

- Host: dedicated QEMU/KVM VM `aegis-gate` (8 vCPU, 7168 MB RAM) inside WSL2
  Ubuntu 24.04 on the dev laptop; full Compose stack with Caddy TLS, Brain,
  PostgreSQL 16, Redis 7, frontend, dnsmasq.
- Start: `2026-12-21T12:24:34Z`; tag `2026-12-20-7d-rc`.
- Command (inside the VM, `/opt/aegis/soak/`):
  ```bash
  AGENT_ENROLL_KEY=... python3 soak_7d.py --agents 20 --duration 7d \
    --sample-interval 300 --base http://127.0.0.1:8000 \
    --out-dir /opt/aegis/soak-7d \
    --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
    --require-docker --tag 2026-12-20-7d-rc
  ```
- Live output inside the VM:
  `/opt/aegis/soak-7d/soak-2026-12-20-7d-rc.jsonl` (samples every 300 s) and
  final report `/opt/aegis/soak-7d/soak-2026-12-20-7d-rc.json` (written at the
  end). Process PID 67364 was running at the latest check.
- First sample (`soak-samples-start.jsonl`, copied from the VM):
  `healthy=true`, `lost=0`, `accepted=20`, `heartbeat=20`, `reports=20`,
  `errors=0`, `enroll_fail=0`, `duplicates=0`; RSS bytes: Brain 1,079,110,533,
  Caddy 55,868,129, dnsmasq 2,441,084, frontend 14,491,320, PostgreSQL
  112,407,347, Redis 3,273,838,821.
- Do not treat this start sample as a passed soak. The final JSON must be
  checked for `passed=true`, continuity, 0 errors, 0 lost events and RSS growth.
- The laptop/WSL host must stay on and must not suspend for the full 7 days;
  otherwise `continuity_gaps_s`/elapsed checks fail the run by design.
