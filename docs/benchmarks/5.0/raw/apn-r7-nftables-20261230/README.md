# R7 nftables live check — rerun 2026-12-30

Branch `5.0/par-agents-network`, HEAD `50c8c24` plus uncommitted agent/flow
work. Disposable privileged container `apn-aegis-brain:latest` on Docker
Desktop/WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`; no host firewall was
changed and all netns/table cleanup is done by `nftables_live_check.py` on exit.

Command:

```bash
REPO_PATH=$(cygpath -m "$(pwd)"); MSYS_NO_PATHCONV=1 docker run --rm --privileged --user 0 \
  -e HOME=/home/aegis --entrypoint sh -v "$REPO_PATH:/repo" -w /repo apn-aegis-brain:latest \
  -lc 'apt-get update -qq && apt-get install -y -qq nftables iproute2 >/dev/null && cd /repo && python infra/policy/nftables_live_check.py'
```

Result: exit 0; `output.txt` sha256
`6daf15e684362fd20f00db493ae1d05f8b15f061d04f3aee3b7e2b7ce7bbf16c`.

```text
PASS: baseline connected, rule applied, connection blocked, rollback restored
ruleset_hash: f0b1ae3536736b337e3dfdce1e9e8503
```

R8 (live `aegis_agent` Windows firewall apply on the host) was **not** run:
host firewall mutation is forbidden in this lane and requires a disposable
elevated Windows VM; the Brain/device unit tests and the historical isolated
Windows N8 check remain the only device evidence.
