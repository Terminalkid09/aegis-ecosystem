# Kraken package distribution evidence (2026-12-23)

Environment: Windows 11 host, Git Bash, WSL Ubuntu 24.04 (`dpkg-deb`, `gpg`),
Docker Desktop with the existing w3 and root stacks running, Python
`.venv315`. Branch `5.0/integration-w3-w4`; no push/merge/tag.

## Commands

```bash
# Build packages (signed with the persistent self-signed pilot key)
VERSION=5.0.0 SIGNING_MODE=self-signed OUT_DIR=dist ./scripts/build-server-deb.sh

# Static packaging contracts
.venv315/Scripts/python.exe -m pytest \
  scripts/tests/test_server_packaging.py scripts/tests/test_join_kraken.py \
  scripts/tests/test_cape_bundle.py -q

# Clean-rootfs Linux lifecycle (4.3.0 old, 5.0.0 new)
docker run --rm -i -v "$PWD/dist:/pkgs:ro" -e OLD_PKGS=/pkgs -e NEW_PKGS=/pkgs \
  python:3.11-slim-bookworm bash /dev/stdin < scripts/tests/linux_package_lifecycle.sh

# Kraken unit suite
docker run --rm -v "$PWD:/repo" -w /repo/services/kraken aegis-kraken:local \
  sh -c 'python -m pytest tests/unit -q --no-cov'

# Windows server packages
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \
  scripts/build-server-msi.ps1 -Edition kraken -Version 5.0.0 -OutDir dist -SelfSigned
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \
  scripts/build-server-msi.ps1 -Edition aegis -Version 5.0.0 -OutDir dist -SelfSigned
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \
  scripts/build-server-msi.ps1 -Edition suite -Version 5.0.0 -OutDir dist -SelfSigned
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_cli.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_msi_admin.ps1

# Live disposable stack from the extracted kraken_5.0.0_amd64.deb
dpkg-deb -x dist/kraken_5.0.0_amd64.deb .tmp/kraken-pkg-live
sh packaging/server/kraken/kraken-env.sh \
  | sed -e 's/^KRAKEN_PORT_EXTERNAL=.*/KRAKEN_PORT_EXTERNAL=18011/' \
        -e 's/^COMPOSE_PROJECT_NAME=.*/COMPOSE_PROJECT_NAME=kraken-dist-test/' \
  > .tmp/kraken-pkg-live.env
cd .tmp/kraken-pkg-live/opt/aegis/kraken
DOCKER_GID=0 docker compose --env-file .tmp/kraken-pkg-live.env build
DOCKER_GID=0 docker compose --env-file .tmp/kraken-pkg-live.env create
DOCKER_GID=0 docker compose --env-file .tmp/kraken-pkg-live.env up -d \
  --remove-orphans aegis-kraken aegis-kraken-control
# API checks used the admin Bearer token; setup token and passwords are not stored here.
# Cleanup:
DOCKER_GID=0 docker compose --env-file .tmp/kraken-pkg-live.env down -v --remove-orphans
```

## Files

- `linux-lifecycle.txt` — full 4.3.0 → 5.0.0 → suite → remove/purge output
  (`98 checks, 0 failed`).
- `live-package.txt` — observed output from the extracted package live run.
- `kraken-unit.txt` — `186 passed` unit output.
- `windows-cli-smoke.txt` — `45` PASS lines, `windows cli smoke PASS`.
- `msi-admin-check.txt` — `34` PASS lines across the three MSI editions.

## Limits

The Linux lifecycle uses stub `systemctl`/`docker`; the live package stack was
started on Docker Desktop from an extracted payload with a disposable project
and port, not via systemd on a clean Linux VM. Windows MSIs were rebuilt and
administratively extracted; a clean elevated host install/start was not run.
