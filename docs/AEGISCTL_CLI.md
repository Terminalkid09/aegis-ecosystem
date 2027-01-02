# `aegisctl` operator CLI

Status: **5.0.0**. `aegisctl` is the single supported command-line interface for
the packaged Aegis, Kraken and Aegis Suite **server** stacks. It is not a desktop
launcher and it does not manage endpoint agents. No endpoint package (deb, rpm,
ipk or MSI) installs it; the separate Windows server MSI puts `aegisctl.cmd` on
the machine `PATH` as `C:\Program Files\Aegis Server\bin\aegisctl.cmd`.

## Migration from `ak` (4.3.0)

Version 5.0 replaces `ak` with `aegisctl` in every server package, script, test
and active document. The old command is **not** kept as an alias. On Linux the
package removes the 4.3 `ak` alternatives link and installs
`/usr/local/bin/aegisctl`; on Windows the server MSI installs `aegisctl.cmd` in
place of `ak.cmd`. To upgrade an existing 4.3.0 host, run `ak update --version
5.0.0 --yes` once (the old installed CLI launches the update). After the update,
use `aegisctl update` for later releases. Scripts, shortcuts and runbooks that
call `ak` must switch to `aegisctl <same command>`.

## What installs it

| Artifact | Installs `aegisctl`? | Components it can manage |
|---|---|---|
| `aegis_<version>_amd64.deb` | Yes | Aegis only |
| `kraken_<version>_amd64.deb` | Yes | Kraken only |
| `aegis-suite_<version>_all.deb` | Yes, through its two dependencies | Aegis, Kraken and the shared `monitoring` stack |
| `aegis-suite-<version>.tar.gz` | Yes, when its server debs are installed | Aegis, Kraken and the shared `monitoring` stack |
| `aegis-server-<version>-x64.msi` | Yes, on Windows | Aegis only through Docker Desktop |
| `kraken-server-<version>-x64.msi` | Yes, on Windows | Kraken only through Docker Desktop |
| `aegis-suite-<version>-x64.msi` | Yes, on Windows | Aegis, Kraken and one shared `monitoring` stack through Docker Desktop |
| `aegis-agent-<version>-x64.msi` | No | None: this is the endpoint agent |
| `aegis-agent_<version>_amd64.deb` | No | None: this is the endpoint agent |
| `aegis-offline_<version>_amd64.deb`, `kraken-offline_<version>_amd64.deb`, `aegis-suite-offline_<version>_all.deb` | Yes | Offline variants with embedded verified OCI archive; same components as standard packages |
| `aegis-server-<version>-offline-x64.msi`, `kraken-server-<version>-offline-x64.msi`, `aegis-suite-<version>-offline-x64.msi` | Yes, on Windows | Offline MSI variants; `aegisctl start` verifies and loads the embedded images |

The same `aegisctl` command set is installed on **Linux and Windows**: Linux
ships `/usr/local/bin/aegisctl` (POSIX shell) and Windows ships `aegisctl.cmd`
with `aegisctl.ps1`. It is not Windows-only; the Linux smoke test and package
lifecycle test cover the same commands. The table includes the offline variants
built with `--offline-images` / `-OfflineImages`.

The endpoint agent also ships as `aegis-agent-<version>-1.x86_64.rpm` and
`aegis-agent_<version>_x86_64.ipk`. None of those four packages installs `aegisctl`
and `aegisctl` never manages them; [PACKAGING.md](PACKAGING.md) documents the endpoint
install, the enrollment token and the kernel requirement.

The server packages install a private copy under
`/usr/local/lib/aegis/aegisctl-aegis` or `aegisctl-kraken`.
`update-alternatives` exposes one of them as `/usr/local/bin/aegisctl`, so
installing both never overwrites a package-owned file. If only Kraken is
installed, `aegisctl` manages only Kraken. With `aegis-suite`, the `monitoring`
component is also available and starts the single shared Prometheus, Grafana and
Alertmanager stack. Use `sudo aegisctl start monitoring`, `aegisctl status
monitoring` and `aegisctl url monitoring`; see [MONITORING.md](MONITORING.md).
Each installed component also has component-aware `configure` options and the
root-only `credentials` view described under "Component configuration" below.

The combined download is `aegis-suite_<version>_all.deb`; it is a metapackage,
not a third copy of the payload. It depends on both complete packages and wires
their shared network, SSO and ingest settings. The `.tar.gz` is the single-file
offline bundle around the same debs.

You do not have to replace an existing Aegis install with the suite to add
Kraken. Install the `kraken` package on the same host and run `sudo aegisctl join`
(the package post-install also calls the idempotent helper when both
`/etc/aegis/server.env` and `/etc/aegis/kraken.env` exist). It aligns SSO and
signed-ingest secrets, enables the integration and routes Kraken under
`/kraken/` without touching Aegis data, rules, users or custom settings.

## Install and first configuration

Install Docker Engine with the Compose v2 plugin first:

```bash
sudo systemctl enable --now docker
docker compose version
docker info
```

Install one stack, or both through the suite:

```bash
sudo apt install ./aegis_5.0.0_amd64.deb
sudo apt install ./kraken_5.0.0_amd64.deb

# Both stacks, keeping the three files in one directory:
sudo apt install ./aegis-suite_5.0.0_all.deb \
  ./aegis_5.0.0_amd64.deb ./kraken_5.0.0_amd64.deb
```

The `aegis` package asks for the public hostname, ACME email and local dashboard
port through debconf. For an unattended install, preseed it:

```bash
sudo debconf-set-selections <<'EOF'
aegis aegis/domain string soc.example.com
aegis aegis/acme_email string ops@example.com
aegis aegis/ui_port string 3000
EOF
sudo DEBIAN_FRONTEND=noninteractive apt install ./aegis_5.0.0_amd64.deb
```

Environment variables are also accepted for immutable images and automation.
They take precedence over the debconf values:

```bash
sudo AEGIS_DOMAIN=soc.example.com \
  ACME_EMAIL=ops@example.com \
  AEGIS_UI_PORT=3005 \
  DEBIAN_FRONTEND=noninteractive \
  apt install ./aegis_5.0.0_amd64.deb
```

`AEGIS_PUBLIC_URL` can override the public origin when the browser-facing URL
is not simply `https://<domain>`.

After installation, verify and configure:

```bash
aegisctl status
aegisctl doctor
aegisctl url
sudo aegisctl configure --domain soc.example.com --email ops@example.com
sudo aegisctl restart aegis
```

`aegisctl configure` changes `/etc/aegis/server.env` without touching generated
secrets. It preserves unrelated `ALLOWED_ORIGINS` entries and adds the HTTPS
origin, the local dashboard origin and `http://localhost:5173` (the Vite
development origin).

## Port 3000 fallback

The dashboard is bound to `127.0.0.1:${AEGIS_UI_PORT:-3000}`; Caddy still reaches
the frontend internally on port 3000. This separation matters: the container
port is fixed, while the host port is configurable.

At install time the package:

1. tries the requested port, default `3000`;
2. if it is already listening, scans `3000-3099` and selects the first free
   port;
3. writes the selected value to `/etc/aegis/server.env` as `AEGIS_UI_PORT`;
4. prints the fallback on stderr and keeps `ALLOWED_ORIGINS` in sync.

When `aegisctl start` finds a stopped Aegis unit whose recorded port is occupied, it
selects a free port and records it before invoking systemd. The unit's build
helper performs the same check at boot, but leaves the port alone when the
running container is the existing Aegis frontend. This is a deliberate
fail-safe for workstations where another development server owns port 3000. If
you request a specific port with `aegisctl configure --port`, an occupied port is a
hard error rather than a silent change:

```bash
sudo aegisctl configure --port 3005
sudo aegisctl restart aegis
aegisctl url
```

To join an Aegis install that already has rules and users to a Kraken install
on the same host (or vice versa), run:

```bash
sudo aegisctl join
sudo aegisctl restart
```

A fresh installation has no default password. After `sudo aegisctl start`, create a
one-time token and open the dashboard to create the first administrator:

```bash
sudo aegisctl setup-token aegis
```

On Windows the same token is available from an elevated PowerShell with
`aegisctl setup-token aegis` (or `docker exec aegis-brain python -m app.admin
setup-token`); no default password is shipped there either. For Kraken use
`aegisctl setup-token kraken`.

Example output:

```text
Aegis dashboard: https://soc.example.com/  (local: http://localhost:3005)
```

## Component configuration

`aegisctl configure` is component-aware. `aegisctl configure` without a
component remains the backward-compatible Aegis form; use an explicit component
for Kraken or monitoring. The command and component can be written in either
order (`aegisctl configure monitoring ...` or `aegisctl monitoring configure`).

With no options each form prints the current non-secret values and changes
nothing:

```bash
sudo aegisctl configure
sudo aegisctl configure kraken
sudo aegisctl configure monitoring
```

### Monitoring: bind address, ports, public URL and password

The monitoring stack is not fixed to `localhost`. On Linux:

```bash
sudo aegisctl configure monitoring \
  --bind-address 10.8.0.5 \
  --grafana-port 3102 \
  --prometheus-port 9190 \
  --alertmanager-port 9193 \
  --grafana-url https://monitoring.soc.example.com \
  --retention 30d \
  --grafana-password-file /root/grafana-pass.txt
sudo aegisctl restart monitoring
```

On Windows run the same options from an elevated PowerShell. Options:
`--bind-address`, `--grafana-port`, `--prometheus-port`,
`--alertmanager-port`, `--grafana-url`, `--retention` and
`--grafana-password-file`; `--restart`/`--no-restart` are accepted. The bind
address defaults to `127.0.0.1`; a non-loopback value publishes the three ports
on that interface and prints a warning. Set `--grafana-url` to the VPN/DNS
origin when users reach Grafana through a reverse proxy or VPN hostname. The
password file must contain one non-empty line of at least 12 characters and is
never printed. `aegisctl configure monitoring` preserves unrelated keys in
`monitoring.env`. See [MONITORING.md](MONITORING.md).

### Kraken: public endpoint, ingest, detonation and CAPEv2

Kraken's local port, suite base path, Brain ingest URL and detonation provider
are configurable without editing env files:

```bash
sudo aegisctl configure kraken --port 8101 --public-base-path /kraken
sudo aegisctl configure kraken --ingest-url http://aegis-brain:8000
# Native QEMU/KVM is the default detonation provider (Linux/KVM host required).
sudo aegisctl configure kraken --native
# Legacy CAPEv2 remains opt-in:
sudo aegisctl configure kraken \
  --cape-url https://cape.lab.example \
  --cape-token-file /root/cape.token \
  --cape-machine win11 --cape-poll-interval 5 --detonation-timeout 180
sudo aegisctl configure kraken --disable-cape
sudo aegisctl restart kraken
```

The default `KRAKEN_DETONATION_PROVIDER` is `native`; `--native` selects it
explicitly. On a Linux/KVM host the native runtime also needs the approved
golden image/manifest and QEMU device/mounts documented in
[KRAKEN_VM_RUNTIME.md](KRAKEN_VM_RUNTIME.md); without them preflight is
fail-closed and the static triage stays available. For a generic HTTP detonator
use `--detonation-url URL` with `--detonation-token-file FILE`; `--disable-cape`
(alias `--disable-detonation`) disables detonation and keeps the provider at
`native`. Token files contain one non-empty line and are never printed.
Changing `--cape-url` or `--detonation-url` without a new token file clears the
old token so it cannot be sent to a different endpoint. The command preserves
unrelated settings and tokens not being rotated. The same options work on the
Windows server packages; CAPEv2 itself remains a separate opt-in host/bundle.
See [KRAKEN_DETONATION.md](KRAKEN_DETONATION.md) and
[KRAKEN_VM_RUNTIME.md](KRAKEN_VM_RUNTIME.md).

### Operator credentials

`aegisctl credentials` is a root/Administrator-only readout for the local
operator. It prints the Aegis API key and agent enrollment key, the Kraken
URLs, and the Grafana admin user/password and URLs. It deliberately does not
print database, JWT, ingest, SSO or detonation tokens. On Linux:

```bash
sudo aegisctl credentials
sudo aegisctl credentials monitoring
sudo aegisctl credentials all
```

On Windows use an elevated PowerShell: `aegisctl credentials monitoring`. On
both platforms the output of `aegisctl url` remains available without root for
URLs only (no passwords or API keys).

## Public URL and TLS

Three values must agree:

| Setting | Meaning |
|---|---|
| `AEGIS_DOMAIN` | Hostname Caddy serves and requests a certificate for |
| `ACME_EMAIL` | ACME account email; `internal` keeps Caddy's internal CA |
| `PUBLIC_BASE_URL` | Public origin used by OIDC callbacks and deployment links |

For a real FQDN:

- point DNS A/AAAA at the host;
- allow inbound ports 80 and 443 for the ACME challenge and HTTPS;
- set a real ACME email;
- keep `PUBLIC_BASE_URL` on the same origin;
- do not expose the lab stack directly to the Internet without the documented
  TLS and firewall controls.

The package does not issue a publicly trusted certificate for `aegis.local`;
that name is lab-only and uses Caddy's internal CA.

## Commands

| Command | Root? | Behavior |
|---|---|---|
| `aegisctl --help` | No | Full command reference. |
| `aegisctl help <command>` | No | Detailed help for one command. |
| `aegisctl version` | No | CLI and installed package versions. |
| `aegisctl status [component]` | No | systemd active/enabled state. |
| `aegisctl ps [component]` | No* | Compose containers, health and ports. |
| `aegisctl logs [component] [-f] [--tail N]` | No* | Container logs; default tail 100. |
| `aegisctl doctor` | No* | Read-only checks for prerequisites, files and memory budget. |
| `aegisctl url [component]` | No | Public and local URLs from the env files. |
| `aegisctl configure [aegis\|kraken\|monitoring] [options]` | Yes* | Change Aegis hostname/email/public URL/port, Kraken endpoint/detonation/CAPEv2 settings, or monitoring bind/URL/ports/retention/password. With no options it only prints current values. |
| `aegisctl credentials [aegis\|kraken\|monitoring\|all]` | Yes | Print service URLs and generated operator credentials (Grafana admin password, Aegis API and agent enrollment keys). It never prints database, JWT, ingest, SSO or detonation tokens. |
| `aegisctl join` | Yes | Wire an existing Kraken install to an existing Aegis install (SSO + signed ingest) without touching data or rules. |
| `aegisctl setup-token [aegis\|kraken\|all]` | Yes | Create and print a single-use token for creating the first administrator in the UI. Run after `aegisctl start` (Linux root; Windows elevated PowerShell). |
| `aegisctl update [options]` | Yes* | Install a selected release, update the CLI and restart services. `--check`/`--dry-run` are read-only. |
| `sudo aegisctl start [component] [--wait]` | Yes | Start through systemd; first start builds images, `--wait` blocks until containers are running. |
| `sudo aegisctl stop [component]` | Yes | Stop through systemd; keep data and enablement. |
| `sudo aegisctl restart [component]` | Yes | Restart after configuration changes. |

\* `configure <component>` with no options is read-only and does not require
root/Administrator; writing configuration requires it. The Docker socket may
still deny access to a non-root user for `ps`/`logs`. The CLI reports the
failure; it does not silently claim success.

Components are `aegis`, `kraken` or `all` (the default). The command and
component can be written in either order:

```bash
sudo aegisctl start
sudo aegisctl start kraken
sudo aegisctl kraken restart
aegisctl status all
```

## Exit status

| Code | Meaning |
|---|---|
| `0` | The requested operation succeeded. |
| `1` | A unit, container, port or file operation failed. |
| `2` | Invalid command, component or option. |

`aegisctl doctor` returns `1` when a required check fails, so it can gate a script:

```bash
aegisctl doctor || exit 1
```

The `Resources:` section reports host RAM, the Docker engine limit and live
container usage. Inside WSL2 that figure is the VM ceiling shared by every
distribution (`memory=` in `%USERPROFILE%\.wslconfig`), not the memory Aegis
requested; see
[OS_COMPATIBILITY.md](OS_COMPATIBILITY.md#5-docker-desktop-memory-on-windows).

## What `start` actually does

`aegisctl start aegis` calls `systemctl start --no-block aegis.service`. The unit:

1. runs `/usr/local/lib/aegis/build-server.sh`;
2. builds the Compose images on the first start or after a package upgrade;
3. runs `docker compose up -d --remove-orphans`;
4. stays enabled for the next boot.

The first build needs network access to the base-image registries and can take
several minutes. `aegisctl status` shows the unit, while `aegisctl ps` and `aegisctl logs` show the
containers. Installing the package does not create a desktop icon because the
server is a headless web service.

### Package-embedded offline images

Offline server variants (`aegis-offline`, `kraken-offline`,
`aegis-suite-offline` and their Windows `-offline` MSIs) include a verified OCI
archive. No extra command is required: `aegisctl start` (or the systemd unit on
Linux) verifies the archive SHA-256 and image manifest, loads the images, and
starts Compose with `--no-build --pull never`. On Linux the helper files are
`/usr/local/lib/aegis/aegis-offline-runtime.sh` and
`/usr/local/lib/aegis/kraken-offline-runtime.sh` (one per package, so both
packages can be installed together) and the runtime archive lives under
`/opt/aegis/server/offline` or `/opt/aegis/kraken/offline`; on Windows the
archive is under `<install root>\offline`. A checksum mismatch or missing image
fails closed. `aegisctl update` is an online path; update an air-gapped host by
installing the newer offline package.

### Waiting for readiness

`aegisctl start --wait` starts the unit synchronously and then polls
`docker compose ps --status running`: it returns 0 only when the component has at
least one running container and no container reports `starting` or `unhealthy`.
`--timeout SECONDS` defaults to 300 and applies per component; a timeout exits 1
and prints the `aegisctl ps` / `aegisctl logs` commands to run next.

Without `--wait` the command returns as soon as systemd queued the unit, because
a first start can spend several minutes building images. On Windows `aegisctl start`
already polls the same way (`docker compose up -d`, then running containers are
checked); `--wait` is accepted there for scripts shared with Linux, and
`--no-wait` restores the immediate return. Neither platform treats a one-shot
service that exits 0 (database init, sandbox image loader) as a failure.

## Windows: server MSI and endpoint MSI

Windows has two separate MSIs. Do not mix them up:

| MSI | Installs | `aegisctl` | Starts before login? |
|---|---|---|---|
| `aegis-server-<version>-x64.msi` | Aegis-only payload, dashboard and `aegisctl` | Yes | No. Docker Desktop is per-user; run `aegisctl start` after login. |
| `kraken-server-<version>-x64.msi` | Kraken-only payload and `aegisctl` | Yes | No. Same Docker Desktop boundary. |
| `aegis-suite-<version>-x64.msi` | Aegis and Kraken together, shared monitoring, dashboard and `aegisctl` | Yes | No. Same Docker Desktop boundary. |
| `aegis-agent-<version>-x64.msi` | `aegis-agent.exe`, optional ETW helper and the `AegisAgent` service | No | Yes, as a Windows service. |

The server MSIs install under their own root (`Aegis Server`, `Kraken Server`
or `Aegis Suite`) and add `...\bin` to the machine `PATH`, so a new PowerShell
can run `aegisctl`. Aegis and suite ask for the public FQDN, ACME email and local
dashboard port in the wizard. Silent installs can pass the same properties:

```powershell
msiexec /i .\aegis-server-5.0.0-x64.msi /qn `
  AEGIS_DOMAIN=soc.example.com ACME_EMAIL=ops@example.com AEGIS_UI_PORT=3005
aegisctl help
aegisctl configure
aegisctl start              # elevated PowerShell
aegisctl url
```

The first `aegisctl start` generates `C:\ProgramData\Aegis\server.env` with random
secrets, builds the images and starts Docker Compose. On `aegis-suite` it also
creates `C:\ProgramData\Aegis\monitoring.env` and includes the shared
`monitoring` component (`aegisctl start monitoring`, `aegisctl url monitoring`).
Use `aegisctl configure monitoring ...` and `aegisctl configure kraken ...` to
change bind/URL/ports, detonation or CAPEv2 settings; `aegisctl configure
<component>` without options prints current values. It requires Docker Desktop
and an elevated PowerShell for writes because the env files are restricted to
Administrators and SYSTEM. `aegisctl ps`, `aegisctl logs`, `aegisctl status`,
`aegisctl url`, read-only `aegisctl configure <component>` and `aegisctl doctor`
are read-only; `aegisctl start`, `aegisctl stop`, `aegisctl restart`, writing
`aegisctl configure` and `aegisctl credentials` need Administrator.

The backend runs on Windows through Docker Desktop; the Linux and Windows server
packages share the same Compose source. Linux containers need the Linux kernel, so on Windows the engine can only run
inside a VM: Docker Desktop owns that WSL2 VM, which is why it is a per-user
application and not a service. On Linux `dockerd` is native and systemd owns it.
Everything that is ours is still native Windows: the MSI, `aegisctl.ps1`, the
FQDN/ACME/port wizard, env generation, ACLs, registry entries and `PATH`.

The **only** remaining parity difference is boot timing: the Linux package owns
a systemd unit and can start at boot; the Windows packages cannot create a
per-machine pre-login container service with Docker Desktop. `aegisctl start`, a
scheduled task at logon, or Docker Desktop's own startup are the supported
Windows bring-up paths. A true pre-login service requires a per-machine
container runtime or a native Windows port, not a cosmetic MSI change. That work
is tracked in [the roadmap](ROADMAP_LIVE_VALIDATION.md).

### Command differences between Linux and Windows

The command names, components and exit codes are identical, so shared scripts
keep working. The mechanisms behind them differ, and the CLI does not pretend
otherwise:

| Area | Linux (deb/rpm) | Windows (server MSI) |
|---|---|---|
| State read by `aegisctl status` | `systemctl is-active` + `is-enabled` for the unit | Docker containers of the Compose project; there is no unit |
| `aegisctl start` timing | Returns after `systemctl start --no-block`; `--wait` polls the containers | Polls until a container runs and none is starting/unhealthy; `--no-wait` returns immediately |
| Boot | Unit enabled at install, containers are `restart: unless-stopped` | No pre-login service; run `aegisctl start` after logon or a logon task |
| `aegisctl stop` | Stops the unit; it stays enabled for the next boot | Stops the Compose containers; `aegisctl start` is the next bring-up |
| `aegisctl configure` | Component-aware `aegis`/`kraken`/`monitoring` options, `--restart` | Same component-aware options plus `--no-restart` |
| `aegisctl update` artifact | `.deb` packages (`aegis`, `kraken`, suite) installed with apt/dpkg | The edition MSI installed with `msiexec`; `--from` also accepts a local `.msi` |
| `aegisctl update --from` | Directory or URL, and requires `--version` | Directory, local MSI or URL; the version can be inferred from the MSI name |
| `aegisctl doctor` | systemd, unit enablement, env file mode `0600`, Docker, memory | Docker Desktop, Compose, env file, dashboard port, elevation, memory |
| Privileges | `sudo` for start/stop/restart/configure/credentials/update | Elevated PowerShell for the same commands |
| `aegisctl version` | CLI version plus `dpkg-query` package versions | CLI version, edition and the installed server version |

Both platforms verify a SHA-256 sidecar before installing an update and refuse a
downgrade without `--allow-downgrade`. On Windows the update must match the
installed edition (Aegis Server, Kraken Server or Aegis Suite); on Linux the
edition is derived from the installed packages, including the `aegis-suite`
metapackage.

The endpoint MSI still accepts `BRAIN_URL=https://...` for a custom server
origin; that property configures the agent, not the server dashboard, and it is
not a Prometheus URL (agents send telemetry to Brain).

## `aegisctl` does not analyze files

`aegisctl` manages server packages, containers and configuration. It is not a
file-scanning CLI: it cannot select a local directory, process or file and
submit it for static analysis or automatic detonation. Today Aegis Total
(`POST /api/v1/total/upload` or the dashboard) analyzes one uploaded file/archive
statically, and Kraken (`POST /api/v1/ops/analysis-jobs` or its dashboard)
analyzes an uploaded file and optionally detonates it through the configured
HTTP provider or CAPEv2. There is no directory/process picker or automatic
static → Kraken handoff yet; see the file-analysis section in
[ARCHITECTURE.md](ARCHITECTURE.md#5-file-analysis-and-detonation-path).

## The endpoint agent is outside `aegisctl`

`aegisctl` manages the server stacks only. The endpoint agent is a separate product
with its own package, unit and lifecycle:

| Platform | Package | Service | Managed by `aegisctl`? |
|---|---|---|---|
| Debian/Ubuntu | `aegis-agent_<version>_amd64.deb` | `aegis-agent.service` | No |
| RHEL/Rocky/Fedora | `aegis-agent-<version>-1.x86_64.rpm` | `aegis-agent.service` | No |
| OpenWrt | `aegis-agent_<version>_x86_64.ipk` | procd init script | No |
| Windows | `aegis-agent-<version>-x64.msi` | `AegisAgent` service | No |

The endpoint packages enable the unit but do not start it, and none of them
contains an enrollment token: write a short-lived, single-use token to
`/etc/aegis-agent/enroll.token` or `C:\ProgramData\Aegis\enroll.token` before the
first start, or the unit fails visibly instead of pretending to enroll. To
upgrade an endpoint, install the newer package over the old one (`sudo dpkg -i`,
`sudo rpm -U`, `opkg install` or `msiexec /i`) after checking its `.sha256`
sidecar; there is no `aegisctl update` path for endpoints. Build, install and
verification commands for every format are in [PACKAGING.md](PACKAGING.md).

`aegisctl` cannot change an endpoint's Brain URL either: endpoint agents are
not server containers. The URL is supplied by the installer/MDM
(`BRAIN_URL`/`AEGIS_BRAIN_URL`) and pinned in the agent identity; changing the
env alone fails closed. Use the signed, two-person `REPOINT_BRAIN` flow in
[AGENT_REPOINT.md](AGENT_REPOINT.md) (or the MDM break-glass re-enroll path in
that document) instead of editing endpoint configuration by hand.

## Update and version selection

`aegisctl update` installs a published release package, which updates both the CLI and
the server payload; the post-install lifecycle rebuilds changed images. It is
explicit, never automatic, and it covers the server packages only: endpoints are
upgraded by reinstalling the endpoint package as described above. `--latest`
selects the latest non-prerelease
release; `--version X.Y.Z` pins one. The updater verifies the SHA-256 sidecar
before apt/dpkg or `msiexec`, preserves the FQDN/ACME/port settings, and
restarts the stack unless `--no-restart` is given.
`apt`/`dpkg` run non-interactively (`DEBIAN_FRONTEND=noninteractive`, conffile
`--force-confdef`/`--force-confold`), so a remote update never stops on a
debconf or conffile question and the existing env files are not rewritten.

```bash
aegisctl update --check
aegisctl update --version 5.0.0 --yes
aegisctl update --version 4.2.1 --allow-downgrade --yes
```

Downgrades require a verified database backup because migrations are not
reversed automatically. Only the current and previous minor lines receive
fixes; older artifacts remain installable while they exist but are EOL. The
full policy is in [RELEASE_POLICY.md](RELEASE_POLICY.md).

## Troubleshooting

```bash
aegisctl doctor
aegisctl status
systemctl status aegis --no-pager
journalctl -u aegis -n 100 --no-pager
aegisctl url
```

Common failures:

- **`docker compose v2 not available`**: install the Compose v2 plugin; the
  Windows Docker CLI shim inside WSL is not sufficient.
- **Docker daemon not reachable**: start Docker Engine or Docker Desktop and
  ensure the current user can access the socket.
- **Port already in use**: `sudo aegisctl configure --port <free-port>` while the
  unit is stopped, then `sudo aegisctl restart aegis`.
- **Dashboard loads but login fails**: use the configured HTTPS origin or set
  `AEGIS_COOKIE_SECURE=false` only for an explicit local HTTP deployment.
- **Kraken page looks empty or unauthorized**: open the console through an
  origin configured in `ALLOWED_ORIGINS` (for the development stack,
  `http://localhost:13000`; Brain also accepts the loopback pair
  `localhost`/`127.0.0.1` for CORS/CSRF after the update). Make sure the
  frontend and Brain containers were recreated after upgrading; older images do
  not include the loopback CORS expansion.
- **Open Kraken UI shows "not secure"**: with the updated frontend nginx and
  Brain, an allowed HTTP console origin receives a same-origin SSO URL (for
  example `http://localhost:13000/kraken/sso`), proxied by nginx to Kraken, so
  no Caddy certificate is involved. If the browser still goes to
  `https://aegis.local:18443/kraken/sso`, the frontend or Brain container is
  still the old image, or the console is deliberately opened on the Caddy
  origin. In that case map the hostname (`custom_hosts.txt`) and trust the
  Caddy internal CA on the workstation, or use a publicly trusted certificate.
  Do not bypass the warning in production. A direct Kraken port has its own
  login; the Aegis Kraken page is only the read-only correlation view.
- **Endpoint MSI installed, no `aegisctl`**: expected. Install `aegis-server`,
  `kraken-server` or `aegis-suite` on the server; `aegisctl` belongs to the server
  packages, not the endpoint agent.

## Related documents

- [Packaging](PACKAGING.md)
- [Operations](OPERATIONS.md)
- [Persistence](PERSISTENCE.md)
- [Pilot runbook](PILOT_RUNBOOK.md)
