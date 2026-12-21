# CLI/monitoring/Kraken configuration pass (2026-12-21)

Scope: `aegisctl` configure/credentials/setup-token parity on Linux and Windows,
configurable shared-monitoring bind/URL/ports/password, Kraken/CAPEv2/HTTP
configuration from the CLI, diagram 05 and documentation updates, rebuilt
5.0.0 `.deb`/MSI artifacts, and the tests run after rebuilding.

Environment: branch `5.0/integration-w3-w4`, Windows build host, Git Bash, WSL
Ubuntu 24.04, Docker Desktop Linux container (`debian:bookworm-slim` for the
package lifecycle), PowerShell 5.1, WiX 5.0.2, Helm v3.16.4, Python
`.venv315`. Generated 2026-12-21.

## Checks passed

| Check | Result | Raw file |
|---|---|---|
| Packaging/CAPE/join/signing pytest | 29 passed in 6.24s | `pytest.txt` |
| Linux `aegisctl` smoke in WSL | `aegisctl smoke PASS` | `aegisctl-smoke.txt` |
| Windows CLI smoke (`test_windows_cli.ps1`) | 45 `PASS` lines, `windows cli smoke PASS`, exit 0 | `windows-cli-smoke.txt` |
| MSI administrative extraction `/a` (`test_windows_msi_admin.ps1`) | 34 `PASS` lines, all three editions PASS; suite checks default bind/root URL, generated Grafana password, `configure monitoring` update, read-only display hides password, `credentials monitoring` hides secrets | `msi-admin-check.txt` |
| Linux package lifecycle, fresh `debian:bookworm-slim` | **98 checks, 0 failed**; adds monitoring bind/root defaults and installed `aegisctl configure monitoring` read-only | `linux-lifecycle.txt` |
| Monitoring Compose syntax and bind address | `config -q` exit 0; `MONITORING_BIND_ADDRESS=10.8.0.5` produces `host_ip: 10.8.0.5` for 3001/9090/9093 | `monitoring-compose-config.txt` |
| Monitoring Compose default | `host_ip: 127.0.0.1` for 3001/9090/9093 | `monitoring-compose-default.txt` |
| Helm v3.16.4 `lint charts/aegis` | 1 chart linted, 0 failed | `helm-ha.txt` |
| Helm `template aegis charts/aegis -f charts/aegis/values-ha.yaml` | 2 Deployments, 2 PDB, 1 Ingress, 0 HPA, `minAvailable: 2` on 2 PDBs, `replicas: 3` on 2 Deployments | `helm-ha.txt` |
| Helm `package` | `aegis-5.0.0.tgz` 5,736 bytes, SHA-256 `35c227a9241d596c7be403d61c13a7316fe40eea45c02eb4676fe662c384d3f5` | `helm-ha.txt` |
| Static checks | 8/8 shell scripts `sh -n` OK; 4/4 PowerShell files parse OK; `check_compose_limits.py` PASS | `static-checks.txt` |
| Docs relative links (`bash scripts/ws_check.sh d`) | `docs-links ok` | `docs-links.txt` |
| Rebuilt artifact `.sha256` sidecars (verified in WSL because Windows MSI sidecars use CRLF) | 7/7 OK (3 debs, suite bundle, 3 MSIs) | `artifact-verify.txt` |

## Rebuilt artifact SHA-256 (from `sha256sum`)

- `aegis_5.0.0_amd64.deb`: `c0c31a906515cf647fc1326e04e11eb7b3ca77f8a724685e9b6e286aeaee02d1`
- `kraken_5.0.0_amd64.deb`: `4c114a71670b2002cbb6b9abe4622e98f9ffc03a081e9390f8b84530df9f7869`
- `aegis-suite_5.0.0_all.deb`: `5cca46aef00a707080e2064755f9d4048e5a508926a29007880842b587c0bfcb`
- `aegis-suite-5.0.0.tar.gz`: `c467c01bb376fd5dad3a3047d40ff99e2952958ba1447a53aaed7ed363c68936`
- `aegis-server-5.0.0-x64.msi`: `433f2f665da00efe2f9461da6ffa35c846c489b19f4fbf4177589cf9e10cba75`
- `kraken-server-5.0.0-x64.msi`: `c3c75c0c7018a190f896c52fb98538c7017495079aa548743fd640e86295d29e`
- `aegis-suite-5.0.0-x64.msi`: `bda52700ac354eb3c351a37ed6fea512c31ec8e9cec706b6f9acb6aea42d5bd4`

The MSIs are self-signed pilot builds; `Authenticode pilot self-signed status:
UnknownError` means the pilot certificate is not trusted on this build host.
The `.cer` files stay in gitignored `dist/` for internal Root + Trusted
Publishers import.

## Not executed / limits

- The shared monitoring stack was **not live-started** (Compose config and
  generated env only); Grafana/Prometheus/Alertmanager UI behavior, live
  scrape of Brain/Kraken and alert delivery are not re-verified in this pass.
- CAPEv2 detonation was **not retested live** here; previous live single-VM
  evidence is under `docs/benchmarks/5.0/raw/cape-live-2026-12-20/`. CAPE URL,
  machine, timeout and token-file configuration paths were exercised through
  `aegisctl` tests and MSI extraction only.
- The Windows MSI test host shell is not elevated. `msiexec /a` extraction and
  installed `--help`/`version` ran directly; the configure/ACL checks ran from
  a copy of the extracted scripts with only the elevation check and ACL calls
  disabled. A real elevated install and first boot remain a clean-VM task.
- 5.0 `.deb`/MSI packages were not installed in a clean VM in this pass; the
  Debian lifecycle uses stub `systemctl`/`docker` in a container.
- The 3-node kind failover demo was not run; the 7-day soak on the dedicated
  VM was left untouched and is still in progress until `2026-12-28T12:24:34Z`.
- No push, merge or tag was done.
