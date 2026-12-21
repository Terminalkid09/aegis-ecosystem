# 5.0 final integration evidence (2026-12-21)

Scope: `aegisctl` rename check, shared suite monitoring (Linux `.deb` and
Windows MSI payload), Helm HA chart packaging, separate CAPEv2 bundle (US-EN
"CAPE"), 5.0 `.deb`/MSI builds, package lifecycle container test, MSI
administrative extraction, docs/gitignore/security audit.

All outputs in this directory are real command output captured on 2026-12-21
from branch `5.0/integration-w3-w4` on the Windows build host (Git Bash, WSL
Ubuntu 24.04, Docker Desktop Linux containers, PowerShell 5.1, WiX 5.0.2).

## Checks passed

| Check | Result | Raw file |
|---|---|---|
| Packaging/CAPE/signing pytest | 18 passed (`test_server_packaging.py`, `test_cape_bundle.py`, `test_release_signing.py`) | `pytest.txt` |
| CAPE bundle pytest | 3 passed | `cape-bundle-pytest.txt` |
| `aegisctl` smoke in WSL | `aegisctl smoke PASS` | `aegisctl-smoke.txt` |
| Linux server package build (relative `OUT_DIR=dist`) | exit 0, 3 debs + suite bundle | `deb-build.txt` |
| Linux lifecycle in fresh `debian:bookworm-slim` container | 95 checks, 0 failed (4.3.0 → 5.0.0 upgrade, suite install/uninstall, monitoring) | `linux-lifecycle.txt` |
| Helm v3.16.4 Linux `lint` | 1 chart linted, 0 failed | `helm-ha.txt` |
| Helm `template -f charts/aegis/values-ha.yaml` | 2 Deployments, 2 PDB (`minAvailable: 2`), 1 Ingress, 0 HPA, 2× `replicas: 3` | `helm-ha.txt` |
| Helm `package` | `aegis-5.0.0.tgz` 5,736 bytes, SHA-256 `3f1137ae83981d9a01df53a12805411d43f07aa2c58902f97b92f7d43ace6f9f` | `helm-ha.txt` |
| Windows server MSI build (`-SelfSigned`, 3 editions) | 3 MSIs + `.sha256` + signing sidecars + `.cer` | `msi-build.txt` |
| MSI administrative extraction `/a` and CLI/config checks | `aegis`, `kraken`, `suite` PASS; suite has monitoring payload and `monitoring.env` restricted to Administrators/SYSTEM | `msi-admin-check.txt` |
| Shared monitoring Compose syntax (`docker compose config -q`, test-only env) | exit 0 | `monitoring-compose-config.txt` |
| CAPE bundle build | `aegis-cape-5.0.0.tar.gz` 7,540 bytes, SHA-256 `ba99b6d9f04a6c786e2eaf7d4b3f34cd1de2d25cf4419b25ceacfeb5694c58fc` | `cape-bundle-build.txt`, `artifact-verify.txt` |
| Release bundle self-test | `[OK] release bundle contract: manifest, checksums and smoke test agree` | `release-bundle-selftest.txt` |
| Artifact checksum/package field verification (WSL) | all OK; deb packages `5.0.0` | `artifact-verify.txt` |
| Docs relative link check (`bash scripts/ws_check.sh d`) | `docs-links ok` | `docs-links.txt` |
| Compose limits check | `compose limits check PASS (env overrides + RDP overlay port)` | `security-audit.txt` |
| Persistence static check | `{"passed": true, "failures": []}` | `security-audit.txt` |
| Shell syntax (`sh -n` on CLI/build/install/monitoring/CAPE scripts) | 11/11 OK | `security-audit.txt` |

Built artifact SHA-256 values (from `deb-build.txt`, `msi-build.txt`,
`artifact-verify.txt`):

- `aegis_5.0.0_amd64.deb`: `3d58c52e159d6a57e9482e568fd352494aaf055f01143085f68894f706bae332`
- `kraken_5.0.0_amd64.deb`: `05386cab4a0ac6126264c75edee10b789d2570e61755dc865c92e72750b04736`
- `aegis-suite_5.0.0_all.deb`: `acb40c9e9c494531fcda18ffc9462f9c2fddea9c3c9d2a3e1351eeeea4d67959`
- `aegis-suite-5.0.0.tar.gz`: `bf5a3d3d4db3e8db51478745544ff6fc0c34a1e352221c0a38ff7ecaf4781e0a`
- `aegis-server-5.0.0-x64.msi`: `87282d9411339e4615ee6564e20ebffe9b3c3fb4fe5a7d24826dd14cca6c02ad`
- `kraken-server-5.0.0-x64.msi`: `1b60b970c7e09b5bd7cb42ed8ae690c3e286df0c93332e8487adc67998b067c5`
- `aegis-suite-5.0.0-x64.msi`: `f984fa26fc6f4f5d33897b6fdb09ed0114362874ff1e5cca138219cd5cf2cf8e`

The MSI build log records `Authenticode pilot self-signed status: UnknownError`
because the pilot certificate is not trusted on this build host; the `.cer`
files are in `dist/` for internal Root + Trusted Publishers import. This is the
documented self-signed pilot trade-off, not a publicly trusted signature.

## Security, documentation and gitignore audit

`security-audit.txt` records:

- local files `.env`, `LAB_CREDENTIALS.txt`, `secret.json`, `token.json`,
  `device.crt`, `device.key`, `.claude/`, `skills-lock.json`, `.freebuff/` and
  `.github/modernize/` are ignored by `.gitignore` (or local excludes);
- no tracked `.env` (only `.env.example` templates), private keys, device
  certificates, lab credential files or session exports; no secret-pattern hits
  in tracked files except one deliberate test fixture string
  (`tests/test_honeytoken_registry.py`);
- `custom_hosts.txt` (1 line: `127.0.0.1 aegis.local`) and `aegis.bat` (183-line
  source-tree launcher) are intentional tracked helper files, not secrets;
- `git diff --check` exit 0 (no whitespace errors; Git only reports CRLF
  normalization warnings);
- `SECURITY.md` updated to 5.0.x/4.3.x and current components (removed legacy
  Guard/Link/NodeTrace excluded); `.gitignore` adds `.claude/`,
  `skills-lock.json`, `.freebuff/`, `.github/modernize/`; raw evidence uses
  `.txt` files so the existing `*.log` ignore rule stays in place;
- active docs updated (`README.md`, `docs/AEGISCTL_CLI.md`,
  `docs/MONITORING.md`, `docs/KUBERNETES_HA.md`, `docs/KRAKEN_DETONATION.md`,
  `docs/PACKAGING.md`, `docs/PILOT_RUNBOOK.md`, `docs/OPERATIONS.md`,
  `docs/THREAT_MODEL.md`, `docs/DOCS_MAP.md`, `packaging/server/README.md`);
  `docs-links ok`.

## Not executed / limits

- **3-node kind failover demo** (`scripts/demo/helm-ha-kind.sh`): NOT executed
  here. The 7-day soak VM inside WSL is active and uses most of the available
  memory; starting kind plus PostgreSQL/Redis would risk the soak. Chart
  lint/template/package passed, and the demo script is in git; run it on a
  workstation with about 4 GB free RAM and record evidence before a production
  HA claim.
- **Clean VM install of the new 5.0 `.deb`s and server MSIs**: NOT executed in
  a clean VM on this pass. Linux package lifecycle ran in a fresh
  `debian:bookworm-slim` container with stub `systemctl`/`docker` (95 checks,
  0 failed); Windows MSIs were extracted administratively (`/a`), and
  `aegisctl.cmd version/help` plus `configure-server.ps1` ran for all three
  editions. A live first boot (`systemctl start`, Docker image builds, reboot)
  and a real Windows elevated install/upgrade/uninstall remain operator/CI
  gates. Earlier clean-QEMU/KVM VM evidence for 4.3.0 packages and the 5.0
  agent MSI is in `docs/benchmarks/5.0/raw/vm-hosts-2026-12-20/`.
- **Shared monitoring stack live start**: NOT started on this host (Docker
  Desktop has unrelated `aegis-ui-*`/`aegis-w3-*` containers and the soak VM
  must not be disturbed). Compose syntax validation passed; container health,
  dashboards and scrape targets need a live host/VM check.
- **Windows suite monitoring live boot**: MSI payload and env generation are
  verified by administrative extraction only; no live Windows start.
- **CAPEv2 live detonation**: not retested on this pass; live evidence from
  2026-12-20 remains in `docs/benchmarks/5.0/raw/cape-live-2026-12-20/`. The
  new separate bundle was built, checksum-verified and tested by
  `scripts/tests/test_cape_bundle.py`.
- **7-day soak**: still running until `2026-12-28T12:24:34Z`; no pass claim.
