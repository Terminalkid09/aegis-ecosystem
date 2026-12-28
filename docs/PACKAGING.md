# Packaging — endpoints and servers

This document explains **how to build and install** the packages. What was
published for each tag and why each asset exists is in
[`RELEASES.md`](RELEASES.md); the two documents do not duplicate each other.

Status: **standard and offline server packages; self-signed pilot signing,
with a free production-trusted path documented in
[RELEASE_SIGNING.md](RELEASE_SIGNING.md).** The default server build uses a persistent self-signed GPG key on Linux
and `-SelfSigned` on Windows (the endpoint MSI keeps `-TestSign`). A trusted production
artifact still requires the operator's Authenticode certificate and protected
GPG key; self-signed is never relabelled as production. The tag workflow signs
the release checksums with cosign keyless OIDC; the endpoint packages are
signed separately with the platform-native tools.

The endpoint MSI and the agent deb install **only the endpoint**. Server
packages are split by scope: `aegis` / `aegis-server` installs Aegis only
(Brain, dashboard, PostgreSQL, Redis, Caddy and backup); `kraken` /
`kraken-server` installs Kraken only; `aegis-suite` installs both stacks plus
the shared monitoring component. Each server package and bundle ships its own
scope-specific README (`packaging/server/aegis/README.md`,
`packaging/server/kraken/README.md`, `packaging/server/aegis-suite/README.md`);
`packaging/server/README.md` is the shared reference. A customer never installs
the soak runner: it is a deferred internal test harness, not a product
component.

## What is in the packages

| Platform | Artifact | Contents |
|---|---|---|
| Windows endpoint | `aegis-agent-<version>-x64.msi` | `aegis-agent.exe`, optional `aegis-etw.exe`, Windows service `AegisAgent`, system environment for unified mode, `C:\ProgramData\Aegis`. |
| Windows server | `aegis-server-<version>-x64.msi` | Aegis-only Compose payload, dashboard, `aegisctl.cmd` on the machine `PATH`, wizard for FQDN/ACME email/port; uses Docker Desktop. |
| Windows server | `kraken-server-<version>-x64.msi` | Kraken-only Compose payload, private database/Redis, `aegisctl.cmd` on the machine `PATH`; uses Docker Desktop. |
| Windows server | `aegis-suite-<version>-x64.msi` | Combined Aegis + Kraken Compose payload plus the shared monitoring stack (`monitoring`), dashboard, `aegisctl.cmd` and wizard; uses Docker Desktop. |
| Debian/Ubuntu | `aegis-agent_<version>_amd64.deb` | `/usr/local/bin/aegis-agent`, optional eBPF collector/object, `aegis-agent.service`, `/etc/aegis-agent/aegis-agent.env.example`, state directory `/var/lib/aegis-agent`. |
| RHEL/Rocky/Fedora | `aegis-agent-<version>-1.x86_64.rpm` | Same files as the deb, systemd unit and `%post` enable-without-start. |
| OpenWrt | `aegis-agent_<version>_x86_64.ipk` | `/usr/sbin/aegis-agent`, procd init script and UCI config. The token is not packaged. |
| Debian/Ubuntu server | `aegis_<version>_amd64.deb` | **Complete Aegis**: Brain, dashboard/frontend, PostgreSQL, Redis, Caddy and backup; Compose files; `aegis.service`; generated `/etc/aegis/server.env`. |
| Debian/Ubuntu server | `kraken_<version>_amd64.deb` | **Complete Kraken**: app, activation controller, private PostgreSQL and Redis (core starts by default); sensors, broker and RDP endpoint are created stopped and activated from the Kraken UI/API; Compose file; `kraken.service`; generated `/etc/aegis/kraken.env`. |
| Debian/Ubuntu server | `aegis-suite_<version>_all.deb` | Combined Aegis + Kraken download: metapackage that installs both complete stacks through `Depends: aegis, kraken`, wires their shared network/SSO/ingest and installs one shared monitoring stack (`/opt/aegis/monitoring`, `aegisctl monitoring`); no duplicated server payload. |
| Debian/Ubuntu server | `aegis-suite-<version>.tar.gz` | One-file pilot bundle: the three debs, agent artifacts for convenience, checksums, `install.sh` and the Aegis Suite README; the installer does **not** install the agent. |
| Debian/Ubuntu offline server | `aegis-offline_<version>_amd64.deb`, `kraken-offline_<version>_amd64.deb`, `aegis-suite-offline_<version>_all.deb` | Offline variants built with `--offline-images ARCHIVE`: same payload plus a verified OCI archive and sidecars under `/opt/aegis/<stack>/offline`; first start loads it and runs Compose with `--no-build --pull never`. |
| Debian/Ubuntu offline server | `aegis-suite-<version>-offline.tar.gz` | One-file offline bundle: the three offline debs, checksums, `install.sh`, CLI/monitoring docs and `AIRGAPPED_TACTICAL.md`; the installer still does **not** install the agent. |
| Windows offline server | `aegis-server-<version>-offline-x64.msi`, `kraken-server-<version>-offline-x64.msi`, `aegis-suite-<version>-offline-x64.msi` | MSI built with `-OfflineImages ARCHIVE`: embeds the verified archive under `offline\`; `aegisctl start` verifies and loads it, then runs Compose with `--no-build --pull never`. |

All endpoint packages install the agent and **do not contain an enrollment token**. The
token is short-lived and single-use; provision it with MDM/Intune/GPO, an
Ansible/Salt state, or the manual one-liner from Deployment Manager. Starting the
service before the token exists produces a visible failed service, not a fake
successful enrollment. The server packages are separate and are described in
"Server packages" below; they do not contain the endpoint agent. `aegis` is
the whole Aegis platform including the dashboard, not a backend-only package;
`kraken` is only Kraken, not Aegis plus Kraken. `aegis-suite` is the combined
Aegis + Kraken download; it brings both stacks together while keeping their
lifecycles separate. Its
post-install is the integration point: a shared `aegis_shared` network, matching
SSO/ingest secrets, Kraken pointed at `aegis-brain:8000`, and the UI under
`/kraken/`. Standalone `aegis` or `kraken` installs are deliberately not wired
to each other.

## Windows packages

### Endpoint agent MSI

Build locally (Windows, Go, WiX 5, PowerShell 5.1+):

```powershell
dotnet tool install --tool-path .tmp/wix5 wix --version 5.0.2
.\.tmp\wix5\wix.exe extension add -g WixToolset.Util.wixext/5.0.2
.\scripts\build-msi.ps1 -Version 5.0.0 -OutDir dist -TestSign
```

`-TestSign` creates an ephemeral self-signed certificate in
`Cert:\CurrentUser\My`, exports the public certificate next to the MSI and calls
`Set-AuthenticodeSignature` with SHA-256. `Get-AuthenticodeSignature` reports
`UnknownError` on a machine that does not trust the ephemeral root; that is the
expected test-chain result. The build fails if the status is `NotSigned`.

For production, use any certificate the operator already owns. There is no
Aegis-specific certificate authority and no secret is required in the source
tree:

```powershell
# PFX from a file, password in an environment variable (not on the command line)
$env:AEGIS_MSI_PFX_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
.\scripts\build-msi.ps1 -Version 5.0.0 -OutDir dist -ProductionSign `
  -PfxPath C:\keys\aegis-codesign.pfx

# Or a certificate already installed in the Windows certificate store
.\scripts\build-msi.ps1 -Version 5.0.0 -OutDir dist -ProductionSign `
  -CertificateThumbprint <thumbprint>
```

Production signing uses `signtool.exe`, RFC 3161 timestamping (default
`http://timestamp.digicert.com`), `signtool verify /pa`, and requires a
`Valid` Authenticode status with a timestamp. Use `-TimestampUrl` to point at
the operator's timestamp authority and `-SignToolPath` when the SDK is not on
`PATH`. An unencrypted PFX is supported only with `-AllowEmptyPfxPassword`.

The certificate is not bundled by this repository. An internal CA certificate
is production-valid when its root is distributed by GPO/Intune to every target;
a public CA certificate is the alternative for external distribution.

Install with MDM or interactively:

```powershell
msiexec /i .\dist\aegis-agent-5.0.0-x64.msi BRAIN_URL=https://aegis.example.com /qn
# Provision the token and ACL, then start the service:
#   C:\ProgramData\Aegis\enroll.token
Start-Service AegisAgent
```

`BRAIN_URL` accepts the server origin (`https://aegis.example.com`) or the API
base (`https://aegis.example.com/api/v1`); the agent appends `/api/v1` when the
URL carries no path, so both the MSI property and the Deployment Manager
one-liner resolve to the same endpoints. In service mode the agent mirrors its
log to `C:\ProgramData\Aegis\agent.log`, including startup failures that would
otherwise reach the Event Log only as `terminated with error 1`.

The MSI sets `AEGIS_AGENT_PROFILE=unified`, `AEGIS_AGENT_MODE=full`,
`AEGIS_BRAIN_URL`, `AEGIS_IDENTITY_DIR` and `AEGIS_ENROLL_TOKEN_FILE`. It also
configures Windows service recovery (three restarts, 5 seconds apart, reset
after one day) through the WiX Util extension. The token file and
`C:\ProgramData\Aegis` ACL are deployment responsibilities; the
MSI does not grant broad write access to ProgramData. Uninstall stops and
removes the service, then removes the installed binaries; the state directory is
retained unless the operator removes it.

The Brain URL is pinned in the enrolled identity, so a later env/MSI change to
`BRAIN_URL` or `AEGIS_BRAIN_URL` alone fails closed instead of silently
redirecting telemetry. For enterprise estates, point agents at a stable DNS/LB
name and use the signed, two-person `REPOINT_BRAIN` workflow to move them to a
different Brain: [AGENT_REPOINT.md](AGENT_REPOINT.md).

Intune/GPO templates and the local post-deployment validator are in
[`deploy/mdm/`](../deploy/mdm/README.md). They are not tenant evidence; the
validator reports `tenant_validation: "not_performed"`.

### Server MSI

Build the Windows server package on Windows with WiX 5 and PowerShell 5.1+:

```powershell
.\scripts\build-server-msi.ps1 -Version 5.0.0 -OutDir dist -SelfSigned
```

The Windows matrix mirrors the Linux packages:

```powershell
.\scripts\build-server-msi.ps1 -Edition aegis  -Version 5.0.0 -OutDir dist -SelfSigned
.\scripts\build-server-msi.ps1 -Edition kraken -Version 5.0.0 -OutDir dist -SelfSigned
.\scripts\build-server-msi.ps1 -Edition suite  -Version 5.0.0 -OutDir dist -SelfSigned
```

It produces `aegis-server-5.0.0-x64.msi`, `kraken-server-5.0.0-x64.msi` and
`aegis-suite-5.0.0-x64.msi`. The `-server` suffix is deliberate: Windows
already has an endpoint `aegis-agent` MSI, and the server artifacts are named
`aegis-server` / `kraken-server` so an operator or MDM policy cannot confuse
them with the endpoint agent. Linux uses the shorter package names `aegis`,
`kraken` and the `aegis-agent` package; `aegis-suite` has the same name on both
platforms. The payload and managed components are equivalent:

| Component | Linux `.deb` | Windows `.msi` |
|---|---|---|
| Aegis server | `aegis_<version>_amd64.deb` | `aegis-server-<version>-x64.msi` |
| Kraken server | `kraken_<version>_amd64.deb` | `kraken-server-<version>-x64.msi` |
| Aegis + Kraken + shared monitoring | `aegis-suite_<version>_all.deb` | `aegis-suite-<version>-x64.msi` |
| Endpoint agent (not `aegisctl`) | `aegis-agent_<version>_amd64.deb` | `aegis-agent-<version>-x64.msi` |

Each MSI is self-contained and installs:

- the selected Compose project under `C:\Program Files\Aegis Server`,
  `C:\Program Files\Kraken Server` or `C:\Program Files\Aegis Suite`;
- a `bin` directory with `aegisctl.cmd`, `aegisctl.ps1` and `configure-server.ps1`;
- `server.env` or `kraken.env` on the first `aegisctl start`, with random secrets and
  an Administrators/SYSTEM-only ACL;
- the machine `PATH` entry for `...\bin`;
- Aegis/suite also install the FQDN/ACME/port wizard; Kraken-only skips it
  because it has no public TLS edge;
- `aegis-suite` additionally installs the shared Prometheus, Grafana and
  Alertmanager payload under `monitoring\`; `aegisctl` generates
  `C:\ProgramData\Aegis\monitoring.env` with the Grafana password, bind
  address, ports and Grafana URL on first start and manages the `monitoring`
  component. Use `aegisctl configure monitoring --bind-address <VPN-IP>
  --grafana-url https://<name>` (elevated) to change them and
  `aegisctl credentials monitoring` to read the generated admin password.
  The optional CAPEv2 host is separate: `aegisctl configure kraken --cape-url
  <url> --cape-token-file <file>` (or the separate `aegis-cape` bundle) attaches
  it; no CAPEv2 ISO or VM is in any server MSI/deb.

Silent installs use the same properties:

```powershell
msiexec /i .\aegis-server-5.0.0-x64.msi /qn `
  AEGIS_DOMAIN=soc.example.com ACME_EMAIL=ops@example.com AEGIS_UI_PORT=3005
msiexec /i .\aegis-suite-5.0.0-x64.msi /qn `
  AEGIS_DOMAIN=soc.example.com ACME_EMAIL=ops@example.com AEGIS_UI_PORT=3005
```

After installation, run `aegisctl configure` (read-only) or `aegisctl configure --domain ...`
from an elevated PowerShell; the first `aegisctl start` generates the env file, builds
the images and starts Compose. `aegisctl doctor` fails closed if Docker Desktop,
Compose v2 or the daemon is missing. `aegisctl update --check` resolves the latest
published release; `aegisctl update --version X.Y.Z` pins one and verifies the
SHA-256 sidecar before running `msiexec`. The server MSIs do **not** create a
pre-login service; Docker Desktop is per-user. This is the remaining difference
from the Linux packages, which own a systemd unit.

Every server MSI is validated with `wix msi validate`. ICE61 (`WIX1076`) is
suppressed **by name** (`wix msi validate -sice ICE61 <msi>`) because
`MajorUpgrade` sets `AllowDowngrades="yes"` on purpose and declares no `Maximum`
version. The warning is expected, the downgrade is intentional, and every other
ICE stays enabled; CI runs the same command for the three editions.

**MSIX:** not emitted as the service package. MSIX is an application packaging
format and does not register a Windows service like `AegisAgent`; using it here
would produce a package that cannot provide the required background service.
The supported Windows installation contracts are the endpoint MSI and the server
MSI above.

## Linux deb

Build locally on Linux (Go, `dpkg-deb`, `gpg`):

```bash
VERSION=5.0.0 SIGNING_MODE=production GPG_KEY_ID=<fingerprint> \
  ./scripts/build-deb.sh
```

The default `SIGNING_MODE=test` generates an ephemeral RSA key in a temporary
`GNUPGHOME`; that is only for CI and local smoke tests. Production refuses to
build without a key already in `GNUPGHOME`, and `SKIP_SIGN=1` is rejected in
production mode. The `.deb` gets a detached armored `.asc`; `gpg --verify` must
pass before the script exits. `GPG_PASSPHRASE_FILE` or `GPG_PASSPHRASE` can be
used for an unattended passphrase-protected key; the repository never stores a
private key.

The cross-build container recipe remains:

```bash
docker run --rm -v "$PWD:/src" -v "$PWD/dist:/out" \
  -e VERSION=5.0.0 -e OUT_DIR=/out \
  -e AGENT_BIN=/src/.tmp/packaging/aegis-agent-linux \
  debian:bookworm-slim \
  bash -lc 'apt-get update -qq && apt-get install -y -qq dpkg-dev gnupg >/dev/null && /src/scripts/build-deb.sh'
```

Install:

```bash
sudo dpkg -i aegis-agent_5.0.0_amd64.deb
sudo install -d -m 0750 /etc/aegis-agent
sudo install -m 0600 /dev/null /etc/aegis-agent/enroll.token  # provision via MDM
sudoedit /etc/aegis-agent/aegis-agent.env
sudo systemctl enable --now aegis-agent
```

Before enabling the unit, `aegis-agent -check` runs the same validation the
service does without touching the network: it exits 1 when the server URL is
missing or malformed and when an explicitly passed `-config` file does not
exist, so it can gate an MDM or Ansible step. A missing enrollment token is
reported as a warning because that is the expected state before the first
start. `AEGIS_BRAIN_URL` (or `BRAIN_URL` in the MSI) is enough: the heartbeat,
update, command, ack and report endpoints are derived from it.

The package enables but does not start the unit in `postinst`. The unit runs as
root because eBPF/auditd require it; `ProtectHome` and `PrivateTmp` are enabled
and `NoNewPrivileges` is deliberately not forced until the eBPF path has a
capability-based unit. Review that before production.

Verify:

```bash
gpg --verify aegis-agent_5.0.0_amd64.deb.asc aegis-agent_5.0.0_amd64.deb
dpkg-deb --info aegis-agent_5.0.0_amd64.deb
sha256sum -c aegis-agent_5.0.0_amd64.deb.sha256
```

## RPM

Build on a host with `rpmbuild`:

```bash
VERSION=5.0.0 ./scripts/build-rpm.sh
```

The RPM installs the same binary, systemd unit and environment template, and
uses `%post` only to enable the unit. Sign the RPM with the operator's RPM/GPG
key after the build; the release workflow does not substitute a test key.

## OpenWrt ipk

Build with `binutils` (for `ar`) and Go:

```bash
VERSION=5.0.0 ./scripts/build-opkg.sh
```

The package uses `procd` and `/etc/config/aegis-agent`; it does not embed a
token and does not start until the operator configures `brain_url` and
provisions `/etc/aegis-agent/enroll.token`.

## Server packages — Aegis, Kraken and suite

Aegis and Kraken are two separate microservices with separate databases, Redis
instances, secrets and lifecycles. The package names now describe the complete
product, not an internal component:

-   `aegis` installs `/opt/aegis/server` with `docker-compose.yml`, the
  production/mTLS/HA overlays, the Caddyfiles, the Brain/frontend/backup
  source build contexts and `/etc/systemd/system/aegis.service`;
- `kraken` installs `/opt/aegis/kraken` with a standalone Compose file,
  the `services/kraken` build context and `/etc/systemd/system/kraken.service`;
- `aegis-suite` is a metapackage with `Depends: aegis (= version), kraken (=
  version)`; it has no service and no duplicated payload. The bundle is the
  one-file download for a pilot that cannot use a repository;
- both generate `/etc/aegis/server.env` or `/etc/aegis/kraken.env` with random
  secrets, mode `0600`, and never overwrite an existing file;
- both enable the unit and verify `systemctl is-enabled`; the post-install
  starts with `systemctl start --no-block` only after `docker compose version`
  and `docker info` succeed.

Standard packages do **not** embed prebuilt OCI images: the first start runs
`docker compose build` from the packaged source, then `docker compose up -d
--remove-orphans`. That first start needs network access to base-image registries
and takes several minutes; later boots use `/var/lib/aegis/<component>/images.ok`,
and a package upgrade removes the marker so the changed service is rebuilt.

The offline variants are built from the same packages plus a verified archive
sealed by [`deploy/airgap/offline-images.sh`](../deploy/airgap/offline-images.sh).
They are opt-in and the standard artifacts keep their normal names, so the same
release can publish both.

### Offline OCI variants (Linux and Windows)

Seal the connected build host once:

```bash
deploy/airgap/offline-images.sh save dist/aegis-offline-images.tar.gz \
  --project aegis --with-kraken --with-monitoring
```

`--with-kraken` enables the `kraken` Compose profile and adds all Kraken
services; `--with-monitoring` adds the Aegis Suite Prometheus, Grafana and
Alertmanager images. The helper writes `ARCHIVE.sha256` and `ARCHIVE.images.txt`
and never pulls an image that is missing locally.

Linux offline package build (also builds the standard set):

```bash
VERSION=5.0.0 ./scripts/build-server-deb.sh \
  --offline-images dist/aegis-offline-images.tar.gz
```

Outputs: `aegis-offline_5.0.0_amd64.deb`, `kraken-offline_5.0.0_amd64.deb`,
`aegis-suite-offline_5.0.0_all.deb` and `aegis-suite-5.0.0-offline.tar.gz`
(plus signatures and `.sha256` sidecars). Offline package names carry
`Provides`/`Conflicts`/`Replaces` against their standard counterpart, so a host
installs either the standard or the offline variant, never both by accident.
The archive and both sidecars are embedded under `/opt/aegis/server/offline` and
`/opt/aegis/kraken/offline`. On boot, `build-server.sh` / `build-kraken.sh`
verify the SHA-256, load the archive, verify every declared image reference and
refuse to build or pull when verification fails. `server-up.sh` and
`kraken-up.sh` then run Compose with `--no-build --pull never`.

Windows offline MSI build:

```powershell
.\scripts\build-server-msi.ps1 -Edition suite -Version 5.0.0 `
  -OfflineImages dist\aegis-offline-images.tar.gz -SelfSigned
```

Output: `aegis-suite-5.0.0-offline-x64.msi` (the same flag works for `-Edition
aegis` and `-Edition kraken`; standard `-x64.msi` names stay unchanged). The
payload embeds the archive under `offline\`; `aegisctl start` verifies the
SHA-256 and manifest, loads the images once (`.ok` marker keyed by digest) and
passes `--no-build --pull never` to Compose. On Windows the server packages do
not contain a monitoring Compose stack unless suite; on Linux the suite offline
bundle covers `aegisctl start monitoring` too.

Limits: the archive is host-architecture specific and must be rebuilt for each
release and CPU architecture. Optional services not included by the seal command
(for example `aegis-ollama`, `aegis-backup`, or CAPEv2) still need their images
added with `--service`; CAPEv2 remains a separate bundle. Migrating an offline
install to a newer release uses a new offline archive and package, not
`aegisctl update` from the Internet.

Build all three packages and the bundle on Linux or in a Debian container:

```bash
VERSION=5.0.0 ./scripts/build-server-deb.sh
```

Install one stack, both stacks, or the suite on a host with Docker Engine and Compose v2 enabled at boot:

```bash
sudo apt install ./aegis_5.0.0_amd64.deb
sudo apt install ./kraken_5.0.0_amd64.deb
# or both through the metapackage, keeping the three debs together:
sudo apt install ./aegis-suite_5.0.0_all.deb \
  ./aegis_5.0.0_amd64.deb ./kraken_5.0.0_amd64.deb
systemctl is-enabled aegis kraken
systemctl status aegis --no-pager
journalctl -u aegis -f
aegisctl status
aegisctl url
```

### Dashboard port, public URL and TLS

The `aegis` package asks for the public hostname, ACME email and local dashboard
port through debconf. Noninteractive installs can preseed the same values or set
`AEGIS_DOMAIN`, `ACME_EMAIL`, `AEGIS_UI_PORT` and optionally
`AEGIS_PUBLIC_URL` in the environment. The values are written once to
`/etc/aegis/server.env`; `aegisctl configure` changes them later without touching
generated secrets.

The dashboard binds to `127.0.0.1:${AEGIS_UI_PORT:-3000}`. Caddy continues to
proxy to the frontend's internal port 3000. If the requested host port is busy,
the package selects the first free port in `3000-3099` and records it, so a
workstation with another service on 3000 still gets a working local URL. A
public URL requires DNS pointing at the host, inbound 80/443 for ACME, a real
`ACME_EMAIL`, and matching `AEGIS_DOMAIN`, `PUBLIC_BASE_URL` and
`ALLOWED_ORIGINS`.

```bash
sudo aegisctl configure --domain soc.example.com --email ops@example.com
sudo aegisctl configure --port 3005
sudo aegisctl restart aegis
aegisctl url
```

See [the complete `aegisctl` reference](AEGISCTL_CLI.md).

The units are `Type=oneshot` with `RemainAfterExit=yes`: they are the boot-time
bring-up, while the containers carry `restart: unless-stopped`. `Restart` is
empty for the unit by design; `systemctl is-enabled` is the reboot contract.

Each server package also installs an operator CLI exposed as `/usr/local/bin/aegisctl`.
`aegis` and `kraken` ship separate copies and `update-alternatives` selects one,
so the packages do not conflict. Typical use:

```bash
aegisctl --help
aegisctl status
sudo aegisctl start [aegis|kraken]
aegisctl ps
aegisctl logs aegis -f
aegisctl doctor
```

`start`, `stop`, `restart`, `configure` (writing), `credentials`, `join`,
`setup-token` and `update` require root and call systemd; `status`, `ps`, `logs`,
`url`, `doctor` and read-only `configure <component>` show the real
unit/container state. `credentials` prints the local operator credentials and
never prints database, JWT, ingest, SSO or detonation tokens.
There is no desktop icon: this is a headless web service, and the dashboard is
opened in a browser. The complete command reference is [AEGISCTL_CLI.md](AEGISCTL_CLI.md).
Both units run as `root` on purpose: they need the Docker socket and host-level
bring-up. Secrets are root-owned `0600`; helpers are `0755`; units are `0644`.
The units use `Wants=docker.service`, not `Requires`, so Docker Desktop WSL can
start them when the CLI/socket is available; a normal Linux server still orders
Docker Engine first. Removal stops and disables the unit but keeps
`/etc/aegis/*.env` and the Docker volumes; back them up before a purge.

### MSI and deb: what still differs

The payloads are the same Compose source and the same operators use the same
`aegisctl` commands, but the packages are not interchangeable. The remaining
differences are deliberate and must be stated in a pilot:

| Area | Debian/Ubuntu package | Windows server MSI |
|---|---|---|
| Signing in this repo's default flow | Self-signed pilot GPG key plus SHA-256; `SIGNING_MODE=production` uses the operator key (GPG is free) | Self-signed pilot server MSI (`-SelfSigned`); endpoint MSI test-signed (`-TestSign`); production uses PFX/thumbprint or SignPath Foundation for approved OSS |
| Boot before login | Yes: systemd unit enabled at install | No: Docker Desktop is per-user, `aegisctl start` after logon (or a logon task) |
| Container runtime | Docker Engine owned by systemd | Docker Desktop (WSL2 VM) owned by the user session |
| Update mechanism | `apt`/`dpkg` with `--force-confdef --force-confold` | `msiexec /qn` on the edition MSI |
| Uninstall | Removes the unit and binaries, keeps env files and volumes | Removes the service/binaries, keeps `C:\ProgramData\Aegis` unless the operator deletes it |
| Privileges | root for lifecycle commands | Administrator for lifecycle commands |
| Dashboard port fallback | Package picks a free port in 3000-3099 | Same behaviour in `aegisctl start`/`configure-server.ps1` |
| Headless CLI | `/usr/local/bin/aegisctl` via update-alternatives | `aegisctl.cmd` on the machine `PATH` |

The MSI cannot honestly provide pre-login availability with Docker Desktop, and
the pilot packages are not publicly trusted until the operator supplies the
Authenticode certificate and the GPG key. Everything else (Compose payload,
dashboard, wizard, env generation, ACLs, `aegisctl` command matrix) is at parity and is
tested by the Windows release run and by CI.

The Windows server path is Docker Desktop, delivered by the three server MSIs.
On 2026-11-22 the same Compose stack was verified healthy on Docker Desktop:
Brain, frontend, Caddy, Kraken, sensors and broker were healthy, with HTTP
200 from Brain/frontend/Kraken and Caddy. The backend is cross-platform and the
server MSIs package the same source. Docker Desktop is a per-user desktop
application, so the MSIs cannot honestly provide pre-login server availability:
use `aegisctl start` after login or a scheduled task at logon. A true pre-login
service requires a per-machine container runtime or a native Windows port. This
is a boot-timing limitation, not a missing component. The endpoint MSI still
accepts `BRAIN_URL` for a custom server origin; that property configures the
agent, not the dashboard. The
server packages are self-signed with the pilot GPG key by default; they are not
publicly trusted. The endpoint MSI/deb use the same self-signed/pilot model
until the operator supplies a trusted Authenticode/GPG identity.

- The WSL test installed and enabled the packages, checked `0600`/`0644`/`0755`
  permissions and parsed the units with a temporary `docker.service` stub. The
  Windows Docker CLI is visible inside this WSL distro, but Compose v2 and the
  daemon socket are not integrated, so `aegisctl start` fails closed before starting
  the unit. A real Linux host with Docker Engine must still run the first
  `systemctl start`, check the containers and reboot.
- **Limit closure (2026-12-18):** `scripts/tests/linux_package_lifecycle.sh`
  passed **81 checks, 0 failed** in a fresh `debian:bookworm-slim` container:
  4.3.0 install → 5.0.0 upgrade (env bytes and operator sentinels preserved,
  `images.ok` removed, new controller/compose payload present, agent state and
  5.0.0 version) → `aegis-suite` install (idempotent shared SSO/ingest wiring)
  → uninstall keeps env files byte-identical and removes the `aegisctl` alternative;
  agent remove keeps state, purge removes it. The container test uses stub
  `systemctl`/`docker` and dummy dependency packages, so a real Linux
  systemd/Docker first boot and Windows MSI install/upgrade/uninstall (elevated
  clean host) remain open. Raw: `docs/benchmarks/5.0/raw/w4-limits-package-lifecycle.txt`.
- **5.0 suite monitoring (2026-12-21):** `scripts/tests/linux_package_lifecycle.sh`
  passed **95 checks, 0 failed** in a fresh `debian:bookworm-slim` container with
  the 4.3.0 old packages and the rebuilt 5.0.0 packages (`aegis`, `kraken`,
  `aegis-suite`, `aegis-agent`). It also checks the shared monitoring Compose
  payload, both dashboards, `aegis-monitoring.service`, the generated
  `/etc/aegis/monitoring.env` (mode `0600`, Grafana password) and unit enablement
  in the suite. This is a clean rootfs container with stub `systemctl`/`docker`,
  not a clean VM with a live systemd/Docker first boot. Raw:
  `docs/benchmarks/5.0/raw/final-audit-2026-12-21/linux-lifecycle.txt`.
- **5.0 CLI/monitoring configuration pass (2026-12-21):** rebuilt the 3 debs
  and 3 MSIs after adding `aegisctl configure monitoring`/`configure kraken`,
  `credentials` and Windows `setup-token`; the Debian lifecycle then passed
  **98 checks, 0 failed** (adds monitoring bind/root defaults and installed
  `aegisctl configure monitoring` read-only). Windows CLI smoke 45 checks and
  MSI `/a` extraction checks 34 passed. Raw:
  `docs/benchmarks/5.0/raw/config-monitoring-2026-12-21/` (`README.md`,
  `linux-lifecycle.txt`, `windows-cli-smoke.txt`, `msi-admin-check.txt`).
- **5.0 Kraken package distribution and live start (2026-12-23):** rebuilt the
  3 debs, the suite bundle and 3 MSIs after fixing two clean-install defects in
  standalone Kraken: the package was missing `design-tokens.json` (import-time
  startup failure) and the first-run hint named the dev container instead of
  the packaged `aegis-kraken`. The Debian lifecycle passed **98 checks, 0
  failed** in a fresh Debian 12 rootfs. The extracted
  `kraken_5.0.0_amd64.deb` built its images, created all containers and started
  only `aegis-kraken` + `aegis-kraken-control` (db/redis healthy; sensors, RDP
  and broker created stopped on port 18011). The live disposable stack passed
  health/login, first-run token → admin setup, native `redteam-assault` with 5
  action checkpoints over real TCP probes, stop ingest of 5 LAB events, and
  activation `off → lab → off` with broker healthy; all test containers,
  volumes and project networks were removed and the w3 stack stayed untouched.
  Windows CLI smoke 45 PASS and MSI admin extraction 34 PASS. Raw and artifact
  hashes: `docs/benchmarks/5.0/kraken-package.md`,
  `docs/benchmarks/5.0/raw/kraken-package-2026-12-23/`. Limits: real clean Linux
  VM with systemd/Docker boot and clean elevated Windows MSI start remain open.
  Package-embedded offline OCI variants (`--offline-images` / `-OfflineImages`)
  were added after that pass and are covered by static/CI contract checks; a
  full multi-GB archive build and clean-host boot remain a host verification.

### Self-signed pilot signing

Free production-trusted path: Linux packages can be signed for production with
a free OpenPGP key (`SIGNING_MODE=production GPG_KEY_ID=...`) and release
checksums already use free cosign keyless OIDC. For a publicly trusted Windows
Authenticode signature with no certificate purchase, SignPath Foundation offers
free code signing to eligible open-source projects after an external approval
and identity-verification process. Until that enrollment exists, server MSIs
remain self-signed pilot artifacts. See [RELEASE_SIGNING.md](RELEASE_SIGNING.md).

```bash
VERSION=5.0.0 SIGNING_MODE=self-signed ./scripts/build-server-deb.sh
gpg --import dist/aegis-pilot-signing-key.asc
gpg --verify dist/aegis_5.0.0_amd64.deb.asc dist/aegis_5.0.0_amd64.deb
```

The public key is in `dist/aegis-pilot-signing-key.asc`; the private key stays
in the local `GNUPGHOME` (default `$HOME/.local/share/aegis-gpg`, or the
operator's existing `GNUPGHOME`) and is never packaged.
A customer who has not imported the key sees an untrusted signature. That is
the accepted pilot trade-off, not a trusted publisher claim. GPG is optional for
a local pilot: SHA-256 is the integrity check, while a self-signed signature adds
provenance only if the public key is distributed. `SIGNING_MODE=unsigned` is
available when an untrusted-signature warning would confuse a demo; the default
pilot profile remains self-signed. `SIGNING_MODE=production` requires
`GPG_KEY_ID` and a protected key, and fails closed without it.
`scripts/release-smoke.py --allow-self-signed` is the explicit pilot override;
the default release check still requires `production`.

## CI and clean-host validation

`.github/workflows/packaging.yml` builds the MSI, endpoint `.deb`, RPM, ipk and
the complete `aegis`/`kraken`/`aegis-suite` server packages. It also
runs:

- **MSI install/uninstall** on a fresh `windows-latest` runner: installs the
  MSI, verifies the binary and `AegisAgent` service, uninstalls, and verifies
  both are gone;
- **deb install/uninstall** on a fresh `ubuntu-latest` runner;
- **RPM install/uninstall** in a disposable `rockylinux:9` container;
- **ipk structure** validation (`debian-binary`, `control.tar.gz`,
  `data.tar.gz`);
- **compose overlays** (`prod`, `ha`, `mtls`, `observability`,
  `kraken-honeypot`) merged with the base file through `docker compose config`
  in the lint job, so an overlay that cannot be merged fails the pull request
  instead of the operator's first `up`;
- **server packages** build, metadata/signature/checksum verification, dashboard
  and Kraken payload checks, and bundle inspection on a clean `ubuntu-latest`
  runner. Actual Docker start/reboot remains a host test.
- **offline variants**: a contract job builds both Linux offline `.deb`
  variants and the offline suite bundle from a fixture archive and verifies
  package names/relationships, embedded archive sidecars, helper scripts and
  bundle contents; the Windows server job builds and administratively extracts
  an offline suite MSI fixture and checks `offline\images.tar.gz` and sidecars.
  The fixture proves packaging, not a real registry-free image boot.
- **CLI parity**: `scripts/tests/aegisctl_smoke.sh` (Linux) and
  `scripts/tests/test_windows_cli.ps1` (Windows) exercise the same command
  matrix; package lifecycle tests cover install/upgrade/remove on Debian.
- **Windows server MSIs** build and administrative extraction on a clean
  `windows-latest` runner for all three editions: checks `aegisctl.cmd`,
  `configure-server.ps1`, the Aegis/Kraken/suite payloads and the wizard. Docker
  Desktop start remains a host test.

- **tag releases** (`v*`): job `release_assets` waits for the release created by
  `ci.yml`, checks that the tag matches the built version and attaches the
  packaged artifacts with their `.sha256` sidecars, never overwriting an asset
  that already exists. It downloads only production-signed artifacts:
  `production_linux_server` builds the three server `.deb` packages with
  `SIGNING_MODE=production`, verifies their detached `.asc` signatures and
  `mode: production` sidecars, and exports `aegis-release-signing-key.asc`.
  The release job rejects any `.deb` or MSI whose sidecar is not `production`
  and attaches the production public key. Test-signed server MSIs (the CI
  default) and the self-signed `aegis-server-packages` artifact are not
  attached. `ci.yml` remains the only job that creates the release. Offline
  variants are not built by the tag jobs; they are an operator build with the
  real OCI archive.
- **pilot tag releases** (`v*`) with the repository variable
  `PILOT_SIGNED_PACKAGES=true` and `PRODUCTION_SIGNING` unset: job
  `pilot_release_assets` attaches the test-signed MSI and the self-signed deb,
  RPM and ipk that the `packaging_*` jobs already built, together with
  `PILOT_SIGNING.txt` (the signing mode of every package) and
  `PILOT_PACKAGES_SHA256SUMS.txt`. It never overwrites an existing asset and it
  does not touch the signed bundle produced by `ci.yml`. The default stays
  fail-closed: without the variable nothing is attached, so `aegisctl update` returns
  404 instead of installing a test certificate.

`workflow_dispatch` with `production_signing=true` runs optional jobs that
consume the operator's repository secrets (`AEGIS_WINDOWS_PFX_BASE64`,
`AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID`).
`production_linux_server` builds the production server `.deb` set, and
`production_windows_server` builds the three production server MSIs. These
secrets are only the CI convenience path; the scripts accept the same
certificate/key files directly for self-hosted or offline builds.

## Production boundary

The code paths and clean-host lifecycle tests are part of 4.3. A production
claim still requires the operator's certificate/key and, where applicable, the
actual MDM tenant policy to be applied. Test signing is never represented as a
production signature.
