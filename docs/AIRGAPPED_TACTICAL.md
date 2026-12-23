# Air-gapped and tactical deployments (5.0)

Status: 2026-12-23, branch `5.0/integration-w3-w4`. Air-gapped and tactical are
**deployment profiles of the same product**, not separate products. This
document describes what the repository provides and what was measured on the
lab host. Evidence: [`benchmarks/5.0/advanced-profiles.md`](benchmarks/5.0/advanced-profiles.md) and
[`benchmarks/5.0/raw/advanced-profiles-2026-12-23/`](benchmarks/5.0/raw/advanced-profiles-2026-12-23/README.md).

## Profiles

| Profile | Network | What is local | Measured here |
|---|---|---|---|
| **Air-gapped** | No Internet on the target host | Prebuilt OCI images loaded from a verified offline archive, local UI assets and local packages | Offline Compose stack, blocked egress from Brain, UI and Time Machine rendered with only localhost requests |
| **Tactical** | Intermittent or absent link to Brain | Edge node with Brain/PostgreSQL/Redis and an endpoint agent whose outbox keeps telemetry and replays it after reconnect | Linux/amd64 static agent enrolled on a disposable Compose stack; Brain stopped, spool non-empty, Brain restarted, samples replayed |

## Air-gapped Compose path

`deploy/airgap/offline-images.sh` seals the images that a Compose project
actually resolves. It never pulls and refuses to save an image that is missing
locally.

### 1. Seal on the connected build host

Build or pull the images with the same Compose project name and files that the
target will use, then run:

```bash
# Core Aegis services (postgres, redis, brain, dnsmasq, frontend, caddy)
deploy/airgap/offline-images.sh save /media/transfer/aegis-offline-images.tar.gz \
  --project aegis

# Include Kraken services as well
deploy/airgap/offline-images.sh save /media/transfer/aegis-offline-images.tar.gz \
  --project aegis --with-kraken
```

The helper writes the archive and two sidecars:

- `ARCHIVE.sha256`: SHA-256 of the archive;
- `ARCHIVE.images.txt`: image ID and reference for every saved image.

It is host-architecture specific; build on the same CPU architecture as the
target. Optional services not listed by default (for example `aegis-ollama` or
`aegis-backup`) can be added with `--service NAME`. The default core list is
`aegis-postgres`, `aegis-redis`, `aegis-brain`, `aegis-dnsmasq`,
`aegis-frontend`, `aegis-caddy`; `--with-kraken` adds the Kraken services from
the root Compose file.

### 2. Carry and verify

Copy the archive and both sidecars. The helper accepts the `--compose-file`,
`--env-file` and `--project` options for non-default layouts. On the target:

```bash
deploy/airgap/offline-images.sh verify /path/to/aegis-offline-images.tar.gz
deploy/airgap/offline-images.sh load   /path/to/aegis-offline-images.tar.gz
```

`load` verifies the SHA-256 before loading and checks that every reference in
`ARCHIVE.images.txt` exists in the local image store afterwards. Tampering is
rejected: a copy with one appended byte failed verification with a SHA-256
mismatch.

### 3. Start without registry access

```bash
docker compose -p aegis --env-file .env up -d --no-build --pull never
```

Keep the same `--project` name as in `save` so the build-image tags resolve to
the loaded references. `--no-build --pull never` prevents Compose from
building or contacting a registry. The archive has no automatic signing or
update mechanism: SHA-256 protects transport integrity, and provenance comes
from the image build/signing pipeline. Deliver updates as a new verified
archive.

### What the drill proved

### Package-embedded offline variants (Linux `.deb` and Windows `.msi`)

For hosts that install from packages instead of running Compose by hand, the
server builders accept the verified archive and produce offline variants with
the images included:

```bash
# Seal with all server stacks and the shared monitoring images
deploy/airgap/offline-images.sh save dist/aegis-offline-images.tar.gz \
  --project aegis --with-kraken --with-monitoring

# Linux offline debs and one-file offline bundle (standard debs are built too)
VERSION=5.0.0 ./scripts/build-server-deb.sh \
  --offline-images dist/aegis-offline-images.tar.gz

# Windows offline MSI (repeat for -Edition aegis / kraken as needed)
.\scripts\build-server-msi.ps1 -Edition suite -Version 5.0.0 `
  -OfflineImages dist\aegis-offline-images.tar.gz -SelfSigned
```

The Linux outputs are `aegis-offline_<version>_amd64.deb`,
`kraken-offline_<version>_amd64.deb`, `aegis-suite-offline_<version>_all.deb`
and `aegis-suite-<version>-offline.tar.gz`; the Windows output is
`aegis-suite-<version>-offline-x64.msi` (or the matching edition). Standard
artifacts and filenames do not change. The package runtime verifies the archive
SHA-256 and `.images.txt` manifest, loads the OCI archive once, and runs Compose
with `--no-build --pull never`; a tampered or incomplete archive fails closed
instead of falling back to the network. On Linux `aegisctl start`/`systemctl
start` triggers this automatically; on Windows `aegisctl start` does the same.
Limits: build the archive on the target CPU architecture, add optional services
(such as Ollama or backup) with `--service`, and update offline hosts by
installing a newer offline package rather than `aegisctl update`.

On 2026-12-23 the helper sealed four images on the Windows/Docker Desktop lab
host: the rebuilt Brain and frontend tagged as disposable offline aliases,
`postgres:16-alpine` and `redis:7-alpine` by digest. Archive:
`393,230,022` bytes gzipped, SHA-256
`047576285e826b126638007ed2d94e15833ea0bab5d1d8a61122c6049c6ac03d`.

- `verify` exited 0; the tampered copy failed with a SHA-256 mismatch; removing
  both Brain/frontend aliases and running `load` restored all four declared
  references.
- A disposable `airgap-drill` stack started with `--no-build --pull never` on a
  Compose network with `Internal=true`. Brain, PostgreSQL and Redis were
  healthy; the frontend was running.
- Egress from Brain was blocked: TCP `1.1.1.1:443` returned
  `OSError [Errno 101] Network is unreachable`; `example.com:80` and
  `https://example.com` failed name resolution (`gaierror -3` /
  `URLError`).
- Because an internal Docker network does not publish host ports, the drill
  used a local-only Caddy reverse proxy (`127.0.0.1:28080`) attached to the
  internal network as an access gateway. The application containers stayed on
  the internal network only. The dashboard returned HTTP 200 and
  `/health/ready` through it returned 200.
- Playwright logged in with a one-time setup admin and rendered Time Machine.
  Every observed request host was `127.0.0.1:28080` (one host, no external
  hosts), with no failed responses after login. Screenshot:
  [`raw/advanced-profiles-2026-12-23/airgap-time-machine.png`](benchmarks/5.0/raw/advanced-profiles-2026-12-23/airgap-time-machine.png).

### Limits of the air-gapped drill

- The archive contained the four images above, not `aegis-caddy`,
  `aegis-dnsmasq` or Kraken; the default save list covers them when sealing the
  full root Compose project. No `aegis-ollama` or `aegis-backup`.
- The drill ran on a Windows/Docker Desktop lab host with HTTP on localhost
  (`COOKIE_SECURE=false`), not on a physical disconnected machine, not over
  production TLS and not with a Windows MSI/Debian package install.
- Server `.deb`/MSI packages still do **not** embed prebuilt OCI images and
  their first start builds from source; this helper is the separate Compose
  bundle path. See [`PACKAGING.md`](PACKAGING.md#server-packages--aegis-kraken-and-suite).
- The localhost gateway is a drill helper, not a new product service.

## Tactical store-and-forward path

An endpoint agent on an edge node uses the `unified` profile and its encrypted
outbox/spool (`/var/lib/aegis-agent/spool/events.spool`, cap `SpoolMaxBytes`,
50 MiB default). When Brain is unreachable, telemetry is held locally; when
Brain returns, the outbox replays it. Sensor heartbeat payloads expose
`outbox_spooled`, `outbox_replayed`, `outbox_sent`, `outbox_dropped` and
`outbox_corrupted`.

### What the drill proved

The Linux/amd64 agent was built static (`CGO_ENABLED=0`, 12,951,889 bytes,
SHA-256 `eba3247e…`) from this tree, placed in an `alpine:3.19` image and
enrolled as `tactical-edge-01` (unified, sensor mode) against a disposable
`tactical-drill` Compose project (PostgreSQL, Redis, Brain and agent all on an
`Internal=true` network).

- Brain was stopped at `2026-12-23T11:02:27Z`; the agent stayed running and
  Brain stayed stopped. Telemetry count was 59 at both outage samples
  (`11:02:27Z` and `11:02:41Z`, unchanged), and the agent spool file held
  4,411 bytes while DNS/connection to `aegis-brain` failed.
- Brain was restarted and became healthy. The spool drained to 0 bytes,
  telemetry count rose from 59 to 79, and 7 replayed samples carried
  timestamps inside the outage window (`replayed_samples_timestamped_inside_outage=7`).
  Agent logs recorded retries (`lookup aegis-brain ... server misbehaving`,
  then `connect: connection refused`).

Raw output: [`raw/advanced-profiles-2026-12-23/tactical.txt`](benchmarks/5.0/raw/advanced-profiles-2026-12-23/tactical.txt).

### Limits of the tactical drill

- The agent stayed alive during the outage and only Brain was restarted. Agent
  process crash/restart while disconnected was not tested; do not claim that
  every in-memory buffered sample survives an agent crash during an outage.
- The spool file stayed at 4,411 bytes during the 10-second outage after the
  first failed flush; additional samples remained in the agent outbox buffer
  and were delivered on reconnect (7 samples timestamped inside the outage).
  The drill did not fill the spool or test the `SpoolMaxBytes` cap.
- It ran on one Docker Desktop host on an internal bridge network, not on a
  physical field device, radio link or with a real intermittent WAN; no
  battery/power-loss test was run.
- SQLite/DB on the edge, Multi-host Brain for tactical, and signed offline
  update installation were not part of this drill.
