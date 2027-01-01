# Kraken 5.0.0 distribution and standalone package verification

> **Nota storica 2026-12-30.** Le verifiche su native lab/redteam/activation in
> questo file si riferiscono a componenti poi rimossi (Lab ritirato il
> 2026-12-30; il literal mode `lab` del controller di attivazione resta un
> dettaglio storico del contratto API congelato). Il packaging lifecycle e i
> gate clean install restano aperti (SK-14).

Date: 2026-12-23
Branch: `5.0/integration-w3-w4` (local, no push/merge/tag)
Raw evidence: `docs/benchmarks/5.0/raw/kraken-package-2026-12-23/`

## Scope

Build the complete server artifacts from the current tree, verify the Kraken
`.deb` payload and upgrade lifecycle, and start the packaged standalone Kraken
stack on a disposable project with only the core containers running.

## Clean-install defects found and fixed before the final build

- The standalone Kraken package did not include
  `frontend/src/lib/design-tokens.json` and its Compose file did not mount it at
  `/app/design-tokens.json`. The Kraken app loads this file at import time, so
  a clean package start would fail. `scripts/build-server-deb.sh` and
  `scripts/build-server-msi.ps1` now ship `design-tokens.json` beside the
  standalone Compose file; `packaging/server/kraken/docker-compose.yml` mounts
  it read-only and sets `DESIGN_TOKENS_PATH`.
- The first-run login hint always named the dev container `kraken_app`, which
  is wrong for the installed package (`aegis-kraken`). The hint now renders
  `SETUP_CONTAINER_NAME`; packaged Compose, the generated Kraken env, the root
  integrated Compose service and the Windows Kraken env pass the correct name.
  The bundled Kraken README now shows `sudo aegisctl setup-token kraken` and
  the Windows equivalent.
- Added a packaging contract test covering the design-tokens payload/mount and
  setup-container hint.

## Rebuilt artifacts (self-signed pilot)

| Artifact | SHA-256 |
|---|---|
| `aegis_5.0.0_amd64.deb` | `05fee3e22be67b6e5e9bae48eb5e7c0f57b8f9fdc768bc9ccfd41b66dab5e50a` |
| `kraken_5.0.0_amd64.deb` | `d01d8ccefe5dc17d8ee69111a28718a83bbbf52e9c34891c45fb056ae13e5ee6` |
| `aegis-suite_5.0.0_all.deb` | `6d092c88a51d4513d7af5795c04ac5242ed8ca65130edfce9030fd97a1fc0076` |
| `aegis-suite-5.0.0.tar.gz` | `128afba1f1d0452f82feae158f792930c8bb27e49638065533832e278b515139` |
| `aegis-server-5.0.0-x64.msi` | `de904679967f1f34417975db6a1d7d854a14e058964ed64255bbe37828328b49` |
| `kraken-server-5.0.0-x64.msi` | `f422093c97e5b05380c19f95aeffbc7defd97d451732b2e38930e087d8038c29` |
| `aegis-suite-5.0.0-x64.msi` | `97c5aa6e894c0d7c7dea6cb8cf06b03355e121caf71e7c22b7254ae3b9e0201b` |

The Kraken `.deb` signature from the persistent self-signed pilot key verifies
with `gpg --verify`; `.sha256` sidecars match for all artifacts (the Windows
MSI sidecars carry CRLF). The three MSIs were rebuilt with `-SelfSigned` after
the packaging fixes; the Windows CLI smoke (`45` PASS) and MSI administrative
extraction (`34` PASS across all editions) pass. The Kraken MSI payload now
contains `design-tokens.json` and `redteam-assault.yaml`.

## Automated and live checks

- Packaging/CAPE/join pytest: **20 passed**.
- Kraken unit suite in the `aegis-kraken:local` test container: **186 passed**.
- `scripts/tests/linux_package_lifecycle.sh` in a fresh
  `python:3.11-slim-bookworm` (Debian 12) container with the 4.3.0 old packages
  and rebuilt 5.0.0 packages: **98 checks, 0 failed** (install 4.3.0 → upgrade
  to 5.0.0 → suite install → remove/purge; operator env bytes preserved,
  images marker cleared, new Kraken payload/controller present).
- Extracted `kraken_5.0.0_amd64.deb` payload:
  - `dpkg-deb` metadata `Package: kraken`, `Version: 5.0.0`;
    payload includes `lab_bridge.py`, `lab_topologies/redteam-assault.yaml`,
    `design-tokens.json`, `login.html`, `lab.js`, `events.js`, licenses,
    systemd unit and helper scripts.
  - Clean extracted package built its Compose images (`docker compose build`,
    exit 0), created all containers, and started only `aegis-kraken` and
    `aegis-kraken-control`; sensors/rdp/broker stayed created stopped.
  - `aegis-kraken`, `aegis-kraken-control`, `aegis-kraken-db`,
    `aegis-kraken-redis` became healthy on loopback `127.0.0.1:18011` (test
    port override).
  - `GET /api/v1/health` → 200; `GET /login` → 200 and the first-run hint
    rendered `docker exec aegis-kraken python scripts/create_admin.py --setup-token`.
  - First-run flow: `setup/status` → required/no token; generated token via
    `docker exec aegis-kraken ... --setup-token`; `POST /api/v1/auth/setup`
    created the admin; `setup/status` → not required.
  - Native lab: `redteam-assault` template listed; start returned 11 listeners
    on `127.77.0.1..4`; five real TCP probes inside the container returned
    HTTP 200, SSH banners, Telnet login and FTP login; all five action
    checkpoints passed; stop returned `ingested_sessions=5`; five
    `AttackEvent` rows were persisted with `threat_tags=lab`.
  - Activation controller: status `mode=off` with sensors/rdp/broker stopped;
    `POST /api/v1/activation {"mode":"lab"}` started all three (broker reached
    healthy); `{"mode":"off"}` stopped them again.
  - Cleanup removed all disposable containers, volumes and project networks;
    the existing w3 stack and soak container were untouched.

## Limits

- The lifecycle test uses stub `systemctl`/`docker` in a clean rootfs; a real
  clean VM with systemd and Docker Engine first boot/reboot is not executed.
- The live package stack ran on Docker Desktop with an extracted `.deb`
  payload and a disposable project/port override, not via `systemctl start
  kraken.service` on a fresh Linux host.
- Windows MSIs were rebuilt and administratively extracted; a clean elevated
  Windows host install/start remains open.
- Prebuilt OCI images for offline/air-gapped install are still Wave 9 work.
- When `aegis_shared` already exists from another Compose project (the live root
  stack), Docker Compose prints a reuse warning; create/up still succeeds and
  attaches Kraken to the shared network.
