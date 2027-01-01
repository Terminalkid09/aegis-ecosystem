#!/bin/sh
# aegisctl - operator CLI for the packaged Aegis and Kraken server stacks.
#
# This file is installed as /usr/local/lib/aegis/aegisctl-aegis and
# /usr/local/lib/aegis/aegisctl-kraken. update-alternatives exposes one copy as
# /usr/local/bin/aegisctl, so a standalone install and the suite use the same commands
# without two packages fighting over the same file.
set -u

AEGISCTL_VERSION="__VERSION__"
# The defaults are the package contract. The AEGISCTL_* overrides make the CLI
# testable without touching a real server installation; they are not needed by
# normal operators.
SERVER_DIR="${AEGISCTL_SERVER_DIR:-/opt/aegis/server}"
KRAKEN_DIR="${AEGISCTL_KRAKEN_DIR:-/opt/aegis/kraken}"
MONITORING_DIR="${AEGISCTL_MONITORING_DIR:-/opt/aegis/monitoring}"
SERVER_ENV="${AEGISCTL_SERVER_ENV:-/etc/aegis/server.env}"
KRAKEN_ENV="${AEGISCTL_KRAKEN_ENV:-/etc/aegis/kraken.env}"
MONITORING_ENV="${AEGISCTL_MONITORING_ENV:-/etc/aegis/monitoring.env}"
SERVER_UNIT="${AEGISCTL_SERVER_UNIT:-aegis.service}"
KRAKEN_UNIT="${AEGISCTL_KRAKEN_UNIT:-kraken.service}"
MONITORING_UNIT="${AEGISCTL_MONITORING_UNIT:-aegis-monitoring.service}"
AEGISCTL_UI_HELPER="${AEGISCTL_UI_HELPER:-/usr/local/lib/aegis/ui-port.sh}"
AEGISCTL_WIRE_SCRIPT="${AEGISCTL_WIRE_SCRIPT:-}"
AEGISCTL_REPO="${AEGISCTL_REPO:-Terminalkid09/aegis-ecosystem}"
AEGISCTL_UPDATE_BASE_URL="${AEGISCTL_UPDATE_BASE_URL:-https://github.com/$AEGISCTL_REPO/releases/download}"
AEGISCTL_LATEST_URL="${AEGISCTL_LATEST_URL:-https://github.com/$AEGISCTL_REPO/releases/latest}"
UPDATE_TMP=""
cleanup_update() {
    [ -z "$UPDATE_TMP" ] || rm -rf "$UPDATE_TMP"
}
trap cleanup_update EXIT HUP INT TERM

if [ -r "$AEGISCTL_UI_HELPER" ]; then
    # shellcheck disable=SC1090
    . "$AEGISCTL_UI_HELPER"
fi

usage() {
    cat <<'EOF'
aegisctl - manage the installed Aegis and Kraken server stacks

Usage:
  aegisctl <command> [component] [options]
  aegisctl <component> [command] [options]
  aegisctl help [command]

Components:
  aegis       Aegis server: Brain, dashboard, PostgreSQL, Redis, Caddy
  kraken      Kraken deception stack: app, sensors, broker, RDP, databases
  monitoring  Aegis Suite shared Prometheus, Grafana and Alertmanager stack
  all         every installed component (default)

Commands:
  start       Start the systemd unit. --wait blocks until containers run.
  stop        Stop the stack. The unit remains enabled for the next boot.
  restart     Stop and start the installed stack.
  status      Show systemd service and boot-enablement state.
  ps          Show the Docker Compose containers and their health.
  logs        Show container logs; use -f to follow and --tail N for a limit.
  doctor      Check systemd, Docker, package files, secrets and memory use.
  url         Print the dashboard, Kraken and monitoring URLs from the installed env files.
  configure   Set Aegis URL/port, Kraken/CAPEv2 endpoints, or monitoring bind/URL/ports.
  credentials Print operator URLs and generated credentials (root only).
  join        Connect an already-installed Kraken to an already-installed Aegis
              (shared SSO and signed ingest) without touching data or rules.
  setup-token Create/print a one-time token for the first admin UI setup.
  update      Install a selected release, update the CLI and restart services.
  version     Print the CLI and installed package versions.
  help        Show this help, or detailed help for one command.

Global options:
  -h, --help       Show help and exit 0.
  --version        Same as: aegisctl version.
  help <command>   Detailed help for start, stop, restart, status, ps, logs,
                   doctor, url, configure, credentials, join, setup-token or update.

Examples:
  sudo aegisctl start
  sudo aegisctl start kraken
  sudo aegisctl kraken restart
  aegisctl status
  aegisctl ps aegis
  aegisctl logs aegis --tail 200
  aegisctl logs aegis -f
  sudo aegisctl configure --domain soc.example.com --email ops@example.com
  sudo aegisctl configure --port 3005
  sudo aegisctl configure monitoring --bind-address 10.8.0.5 --grafana-url https://soc-monitoring.example.com
  sudo aegisctl configure kraken --cape-url https://cape.lab.example --cape-token-file /root/cape.token
  sudo aegisctl credentials monitoring
  sudo aegisctl join
  sudo aegisctl setup-token aegis
  aegisctl update --check
  sudo aegisctl update --version 4.2.1 --allow-downgrade --yes
  aegisctl url

Privileges:
  start, stop, restart, configure, credentials, join, setup-token and update
  require root. status, ps, logs, url, doctor and update --check/--dry-run are
  read-only and do not require root, though the Docker socket may restrict
  access to logs/ps. `aegisctl configure <component>` with no options is read-only.

Dashboard port and URL:
  The Aegis dashboard binds to 127.0.0.1:${AEGIS_UI_PORT:-3000}. The server
  package picks the first free port in 3000-3099 at install time when 3000 is
  busy. A public URL is configured with AEGIS_DOMAIN, ACME_EMAIL and
  PUBLIC_BASE_URL; use aegisctl configure for changes after installation.

Exit status:
  0  success
  1  a unit, container, port or file operation failed
  2  invalid command, component or option

Files:
  /etc/aegis/server.env       Aegis secrets and public URL settings (0600)
  /etc/aegis/kraken.env       Kraken secrets (0600)
  /etc/aegis/monitoring.env   Monitoring bind address, ports, Grafana URL and admin password (0600)
  /opt/aegis/server           Aegis Compose project
  /opt/aegis/kraken           Kraken Compose project
  /opt/aegis/monitoring       Shared suite monitoring Compose project
  /usr/local/bin/aegisctl     symlink managed by update-alternatives

The server is headless: installing a .deb does not create a desktop icon.
Open the dashboard in a browser after the stack is healthy. On Windows the
separate aegis-server MSI installs this CLI as aegisctl.cmd; the endpoint agent MSI
does not install it.
EOF
}

command_usage() {
    case "$1" in
        start)
            cat <<'EOF'
Usage: sudo aegisctl start [aegis|kraken|monitoring|all] [--wait] [--timeout SECONDS]

Start the selected installed systemd units. Without --wait the unit starts with
--no-block and the command returns immediately; the first start builds the
Docker images and can take several minutes. With --wait the unit is started
synchronously and the command polls `docker compose ps` until the component has
at least one running container and no container is starting or unhealthy.
--timeout defaults to 300 seconds and applies per component.

If the dashboard port is occupied while the unit is stopped, aegisctl selects a free
port and records it in /etc/aegis/server.env before starting Aegis.
EOF
            ;;
        stop)
            cat <<'EOF'
Usage: sudo aegisctl stop [aegis|kraken|monitoring|all]

Stop the selected systemd units. They stay enabled and their containers are
stopped with the Compose project; data volumes and secrets are not removed.
EOF
            ;;
        restart)
            cat <<'EOF'
Usage: sudo aegisctl restart [aegis|kraken|monitoring|all]

Restart the selected units. Use this after changing /etc/aegis/*.env or after
aegisctl configure. Docker images are rebuilt only when the package upgrade marker
was removed.
EOF
            ;;
        status)
            cat <<'EOF'
Usage: aegisctl status [aegis|kraken|monitoring|all]

Show systemd active state and boot enablement for each installed component.
This command works without Docker access, but the unit state is only meaningful
on a systemd host.
EOF
            ;;
        ps)
            cat <<'EOF'
Usage: aegisctl ps [aegis|kraken|monitoring|all]

Show the Docker Compose containers, health and published ports. Requires the
Docker CLI, Compose v2 and permission to access the Docker socket.
EOF
            ;;
        logs)
            cat <<'EOF'
Usage: aegisctl logs [aegis|kraken|monitoring|all] [--tail N] [-f|--follow]

Show container logs. The default tail is 100 lines. -f follows until Ctrl-C.
EOF
            ;;
        doctor)
            cat <<'EOF'
Usage: aegisctl doctor

Check systemd, the Docker CLI/daemon, Compose v2, installed components, env file
permissions and boot enablement. It also prints the memory budget: host RAM,
the Docker engine limit, live container usage and, inside WSL, a reminder that
the figure includes the VM page cache. It does not start or change anything. A
failed check returns exit status 1 so scripts can gate on it.
EOF
            ;;
        url)
            cat <<'EOF'
Usage: aegisctl url [aegis|kraken|monitoring|all]

Print the public dashboard URL and the local dashboard URL from server.env,
plus the Kraken endpoint and suite path, and the monitoring bind address, Grafana
URL and Prometheus/Alertmanager endpoints. The printed URL is the same one used
by Caddy, OIDC callbacks and deployment links.
EOF
            ;;
        configure)
            cat <<'EOF'
Usage:
  sudo aegisctl configure [aegis] [options]
  sudo aegisctl configure kraken [options]
  sudo aegisctl configure monitoring [options]

Without a component the command configures Aegis (backward compatible). With no
options the command prints the current values and changes nothing. Every
component option preserves unrelated settings and secrets.

Aegis options:
  --domain FQDN           Public DNS name, for example soc.example.com.
  --email ADDRESS         ACME account email; use a real address with a public FQDN.
  --public-url URL        Public origin, for example https://soc.example.com.
  --port PORT             Local 127.0.0.1 dashboard port (1-65535).
  --restart|--no-restart  Restart aegis.service after writing the configuration.

Kraken options:
  --port PORT             Local 127.0.0.1 Kraken port (1-65535).
  --public-base-path PATH Suite path behind Caddy (default /kraken; empty for /).
  --ingest-url URL        Brain ingest URL used by Kraken signed ingest.
  --native                Enable Kraken native QEMU/KVM detonation (default provider; a golden image must be provisioned on the host).
  --cape-url URL          Enable CAPEv2 detonation against this CAPE API URL.
  --cape-token-file FILE  Read the CAPE API token from a one-line file.
  --cape-machine NAME     CAPE VM/machine name (optional).
  --cape-poll-interval N  CAPE poll interval in seconds (1-3600).
  --detonation-url URL    Enable generic HTTP detonation against this URL.
  --detonation-token-file FILE  Read the detonation token from a one-line file.
  --detonation-timeout N  Detonation timeout in seconds (5-3600).
  --disable-cape|--disable-detonation  Disable detonation.
  --restart|--no-restart  Restart kraken.service after writing the configuration.

Monitoring options:
  --bind-address IP       Host IP/interface for published ports (default
                          127.0.0.1; use the VPN interface IP to expose only on VPN).
  --grafana-port PORT     Published Grafana port (default 3001).
  --prometheus-port PORT  Published Prometheus port (default 9090).
  --alertmanager-port PORT Published Alertmanager port (default 9093).
  --grafana-url URL       Public origin Grafana uses in links (GRAFANA_ROOT_URL).
  --retention VALUE       Prometheus retention, for example 30d (default 14d).
  --grafana-password-file FILE  Set a new Grafana admin password (12+ chars).
  --restart|--no-restart  Restart aegis-monitoring.service after writing.

General:
  -h, --help              Show this help.

Aegis: the command preserves unrelated ALLOWED_ORIGINS entries and adds the new
HTTPS origin, local dashboard origin and Vite development origin. It never
rewrites secrets. If the requested port is already in use the command fails
instead of silently changing it; use `aegisctl start` to let the start-time
fallback choose one.

Kraken: token values are never printed. The default provider is native QEMU/KVM;
CAPEv2 and HTTP are explicit opt-in external providers. Changing a detonation URL
without a new token file clears the old token so it cannot leak to a new endpoint.
See docs/KRAKEN_DETONATION.md and docs/KRAKEN_VM_RUNTIME.md.

Monitoring: binding a non-loopback address exposes Grafana, Prometheus and
Alertmanager on that interface. Restrict access with the VPN/firewall or a TLS
authenticated reverse proxy. The Go agents do not send metrics to Prometheus;
they send telemetry to Aegis Brain, which Prometheus scrapes.
EOF
            ;;
        credentials)
            cat <<'EOF'
Usage: sudo aegisctl credentials [aegis|kraken|monitoring|all]

Print dashboard/service URLs and generated operator credentials from the
installed env files. Intended for the local root/Administrator operator only.
It prints the monitoring Grafana admin password, the Aegis API and agent
enrollment keys and service URLs. It never prints database, JWT, ingest or SSO
secrets. For the first Aegis or Kraken admin use `sudo aegisctl setup-token`; no
default UI password is shipped.
EOF
            ;;
        join)
            cat <<'EOF'
Usage: sudo aegisctl join

Connect an already-installed Kraken stack to an already-installed Aegis stack.
It reuses the existing /etc/aegis/server.env and /etc/aegis/kraken.env,
aligns the SSO and signed-ingest secrets, enables the integration and routes
Kraken under /kraken/. It never changes Aegis data, rules, users or operators
settings; rerunning it is idempotent. Both packages must be installed.
EOF
            ;;
        setup-token)
            cat <<'EOF'
Usage: sudo aegisctl setup-token [aegis|kraken|monitoring|all]

Create and print a single-use token for creating the first administrator in
the dashboard. Run it after `sudo aegisctl start`; no default password exists. The
token is valid for 30 minutes and stops working once an admin exists. Only the
SHA-256 hash is stored, so the token is shown only in this command output.
EOF
            ;;
        version)
            cat <<'EOF'
Usage: aegisctl version

Print the CLI version and the installed aegis/kraken package versions.
EOF
            ;;
        update)
            cat <<'EOF'
Usage: aegisctl update [options]

Install a published release package, which updates both the aegisctl CLI and the
server payload, then restart the installed units. The SHA-256 sidecar must
match before apt/dpkg is allowed to change the host.

Options:
  --version VERSION   Install an explicit version, for example 4.2.1.
  --from DIR|URL      Local directory or release base URL. Default: GitHub release.
  --latest            Resolve the latest published, non-prerelease release.
  --check             Print current and target versions; change nothing.
  --allow-downgrade   Permit an older version after a verified database backup.
  --no-restart        Install packages but do not restart the units.
  --yes               Do not ask for confirmation.
  --dry-run           Resolve and validate without installing.
  -h, --help          Show this help.

Only the current and previous minor lines receive fixes; older versions remain
installable only while their published artifacts exist. See
/usr/share/doc/aegis/RELEASE_POLICY.md or the repository copy.
EOF
            ;;
        *)
            printf 'aegisctl: unknown command: %s\n\n' "$1" >&2
            usage >&2
            return 2
            ;;
    esac
}

die() {
    printf 'aegisctl: %s\n' "$*" >&2
    exit 1
}

usage_error() {
    printf 'aegisctl: %s\n' "$*" >&2
    exit 2
}

installed() {
    case "$1" in
        aegis)      [ -d "$SERVER_DIR" ] ;;
        kraken)     [ -d "$KRAKEN_DIR" ] ;;
        monitoring) [ -d "$MONITORING_DIR" ] ;;
        *)          return 1 ;;
    esac
}

list_components() {
    case "$1" in
        aegis)
            installed aegis && printf '%s\n' aegis
            ;;
        kraken)
            installed kraken && printf '%s\n' kraken
            ;;
        monitoring)
            installed monitoring && printf '%s\n' monitoring
            ;;
        all)
            installed aegis && printf '%s\n' aegis
            installed kraken && printf '%s\n' kraken
            installed monitoring && printf '%s\n' monitoring
            ;;
        *)
            return 1
            ;;
    esac
}

component_dir() {
    case "$1" in
        aegis)      printf '%s\n' "$SERVER_DIR" ;;
        kraken)     printf '%s\n' "$KRAKEN_DIR" ;;
        monitoring) printf '%s\n' "$MONITORING_DIR" ;;
    esac
}

component_env() {
    case "$1" in
        aegis)      printf '%s\n' "$SERVER_ENV" ;;
        kraken)     printf '%s\n' "$KRAKEN_ENV" ;;
        monitoring) printf '%s\n' "$MONITORING_ENV" ;;
    esac
}

component_unit() {
    case "$1" in
        aegis)      printf '%s\n' "$SERVER_UNIT" ;;
        kraken)     printf '%s\n' "$KRAKEN_UNIT" ;;
        monitoring) printf '%s\n' "$MONITORING_UNIT" ;;
    esac
}

env_value() {
    key="$1"
    file="$2"
    [ -s "$file" ] || return 0
    sed -n "s/^${key}=//p" "$file" | head -n 1
}

require_root() {
    [ "$(id -u)" -eq 0 ] || die "$1 requires root; try: sudo aegisctl $1"
}

require_systemd() {
    command -v systemctl >/dev/null 2>&1 \
        || die "systemctl not found; this CLI manages systemd server units"
    [ -d /run/systemd/system ] \
        || die "systemd is not running here; start the unit on a Linux server with Docker Engine"
}

compose_available() {
    output="$(docker compose version 2>/dev/null || true)"
    case "$output" in
        *"Docker Compose version"*) return 0 ;;
        *) return 1 ;;
    esac
}

daemon_available() {
    server_version="$(docker info --format '{{.ServerVersion}}' 2>/dev/null || true)"
    [ -n "$server_version" ]
}

require_docker() {
    command -v docker >/dev/null 2>&1 \
        || die "docker not found; install Docker Engine with the Compose v2 plugin"
    compose_available \
        || die "docker compose v2 not available; install the Compose plugin"
    daemon_available \
        || die "Docker daemon is not reachable; run 'sudo systemctl enable --now docker' or start Docker Desktop"
}

COMPONENTS=
require_components() {
    requested="$1"
    COMPONENTS="$(list_components "$requested")"
    [ -n "$COMPONENTS" ] \
        || die "no installed component matches '$requested' (install aegis, kraken, or aegis-suite for monitoring)"
}

# If a stopped Aegis unit would collide with another process on its recorded
# dashboard port, select a free port before Compose starts. This keeps a normal
# workstation usable even when something else already owns 3000.
aegis_ui_port_guard() {
    [ -s "$SERVER_ENV" ] || return 0
    command -v aegisctl_port_in_use >/dev/null 2>&1 || return 0
    command -v aegisctl_find_free_ui_port >/dev/null 2>&1 || return 0
    command -v systemctl >/dev/null 2>&1 || return 0

    if systemctl is-active --quiet "$SERVER_UNIT" 2>/dev/null; then
        return 0
    fi

    current="$(env_value AEGIS_UI_PORT "$SERVER_ENV")"
    current="${current:-3000}"
    if ! aegisctl_port_in_use "$current"; then
        return 0
    fi

    replacement="$(aegisctl_find_free_ui_port "$current" 2>/dev/null || true)"
    [ -n "$replacement" ] \
        || die "dashboard port $current is busy and no free port exists in 3000-3099"
    aegisctl_set_env AEGIS_UI_PORT "$replacement" "$SERVER_ENV"
    aegisctl_add_origins "$SERVER_ENV" "http://localhost:$replacement"
    chmod 0600 "$SERVER_ENV"
    printf 'aegisctl: dashboard port %s is busy; switched to %s\n' "$current" "$replacement"
}

# Poll the component's Compose project until at least one container is running
# and no container reports a "starting" or "unhealthy" health state. Stopped
# one-shot services (init, sandbox image loaders) are intentionally ignored.
wait_for_component() {
    component="$1"
    limit="$2"
    waited=0
    directory="$(component_dir "$component")"
    env_file="$(component_env "$component")"

    while :; do
        if ( cd "$directory" && docker compose --env-file "$env_file" \
                ps --status running --format '{{.Health}}' 2>/dev/null ) \
            | awk 'NF { total++; if ($1 == "starting" || $1 == "unhealthy") bad = 1 }
                   END { exit (total > 0 && !bad) ? 0 : 1 }'; then
            printf 'Ready %s: %s\n' "$component" \
                "$( cd "$directory" && docker compose --env-file "$env_file" \
                    ps --status running --format '{{.Names}}' 2>/dev/null | wc -l ) container(s) running"
            return 0
        fi
        if [ "$waited" -ge "$limit" ]; then
            die "timed out after ${limit}s waiting for $component; check: aegisctl ps $component and aegisctl logs $component"
        fi
        sleep 5
        waited=$((waited + 5))
    done
}

cmd_start() {
    component="$1"
    shift
    wait_ready=0
    wait_timeout="${AEGISCTL_START_TIMEOUT:-300}"

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --wait)
                wait_ready=1
                shift
                ;;
            --timeout)
                [ "$#" -ge 2 ] || usage_error "--timeout requires seconds"
                wait_timeout="$2"
                shift 2
                ;;
            *)
                usage_error "unknown start option: $1"
                ;;
        esac
    done
    case "$wait_timeout" in
        ''|*[!0-9]*) usage_error "--timeout must be a number of seconds" ;;
    esac

    require_root start
    require_systemd
    require_docker
    require_components "$component"
    case "$COMPONENTS" in
        *aegis*) aegis_ui_port_guard ;;
    esac
    for component in $COMPONENTS; do
        unit="$(component_unit "$component")"
        printf 'Starting %s (%s)...\n' "$component" "$unit"
        if [ "$wait_ready" -eq 1 ]; then
            systemctl start "$unit" || die "systemctl start $unit failed"
            wait_for_component "$component" "$wait_timeout"
        else
            systemctl start --no-block "$unit" || die "systemctl start $unit failed"
            printf 'Started %s; the first start builds images. Check with: aegisctl status\n' "$component"
        fi
    done
}

cmd_stop() {
    require_root stop
    require_systemd
    require_components "$1"
    for component in $COMPONENTS; do
        unit="$(component_unit "$component")"
        printf 'Stopping %s (%s)...\n' "$component" "$unit"
        systemctl stop "$unit" || die "systemctl stop $unit failed"
    done
}

cmd_restart() {
    require_root restart
    require_systemd
    require_docker
    require_components "$1"
    case "$COMPONENTS" in
        *aegis*) aegis_ui_port_guard ;;
    esac
    for component in $COMPONENTS; do
        unit="$(component_unit "$component")"
        printf 'Restarting %s (%s)...\n' "$component" "$unit"
        systemctl restart "$unit" || die "systemctl restart $unit failed"
    done
}

cmd_status() {
    require_components "$1"
    for component in $COMPONENTS; do
        unit="$(component_unit "$component")"
        active=unknown
        enabled=unknown
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            active="$(systemctl is-active "$unit" 2>/dev/null || true)"
            enabled="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        fi
        printf '%-8s service=%-10s boot=%s\n' "$component" "$active" "$enabled"
    done
    printf '\nContainer details: aegisctl ps [component]\n'
}

cmd_ps() {
    require_docker
    require_components "$1"
    rc=0
    for component in $COMPONENTS; do
        directory="$(component_dir "$component")"
        env_file="$(component_env "$component")"
        printf '== %s ==\n' "$component"
        ( cd "$directory" && docker compose --env-file "$env_file" ps ) || rc=1
    done
    return "$rc"
}

cmd_logs() {
    component="$1"
    shift
    follow=0
    tail_lines=100

    while [ "$#" -gt 0 ]; do
        case "$1" in
            -f|--follow)
                follow=1
                shift
                ;;
            --tail)
                [ "$#" -ge 2 ] || usage_error "--tail requires a number"
                tail_lines="$2"
                shift 2
                ;;
            -n)
                [ "$#" -ge 2 ] || usage_error "-n requires a number"
                tail_lines="$2"
                shift 2
                ;;
            *)
                usage_error "unknown logs option: $1"
                ;;
        esac
    done

    require_docker
    require_components "$component"
    rc=0
    for name in $COMPONENTS; do
        directory="$(component_dir "$name")"
        env_file="$(component_env "$name")"
        printf '== %s ==\n' "$name"
        if [ "$follow" -eq 1 ]; then
            ( cd "$directory" && docker compose --env-file "$env_file" logs --tail "$tail_lines" -f ) || rc=1
        else
            ( cd "$directory" && docker compose --env-file "$env_file" logs --tail "$tail_lines" ) || rc=1
        fi
    done
    return "$rc"
}

cmd_doctor() {
    rc=0

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        printf 'OK    systemd is running\n'
    else
        printf 'FAIL  systemd is not running; server units cannot start\n'
        rc=1
    fi

    if command -v docker >/dev/null 2>&1; then
        printf 'OK    docker CLI found\n'
        if compose_available; then
            printf 'OK    docker compose v2 found\n'
        else
            printf 'FAIL  docker compose v2 not found\n'
            rc=1
        fi
        if compose_available; then
            if daemon_available; then
                printf 'OK    Docker daemon is reachable\n'
            else
                printf 'WARN  Docker daemon is not reachable (or this user cannot access the socket)\n'
            fi
        else
            printf 'SKIP  Docker daemon check (Compose v2 is missing)\n'
        fi
    else
        printf 'FAIL  docker CLI not found\n'
        rc=1
    fi

    if [ "$(id -u)" -eq 0 ]; then
        printf 'OK    running as root (lifecycle commands available)\n'
    else
        printf 'WARN  not root; start/stop/restart need sudo\n'
    fi

    printf '\nResources:\n'
    if [ -r /proc/meminfo ]; then
        awk '/^MemTotal:/ { printf "INFO  host memory: %.1f GiB\n", $2 / 1048576 }
             /^MemAvailable:/ { printf "INFO  host memory available: %.1f GiB\n", $2 / 1048576 }' \
            /proc/meminfo
    fi
    if grep -qi microsoft /proc/version 2>/dev/null; then
        printf 'INFO  WSL detected: this is the VM ceiling, not Aegis usage. Set\n'
        printf '      memory= and autoMemoryReclaim=gradual in %%USERPROFILE%%\\.wslconfig.\n'
    fi
    if command -v docker >/dev/null 2>&1 && daemon_available; then
        engine_mem="$(docker info --format '{{.MemTotal}}' 2>/dev/null || true)"
        engine_cpu="$(docker info --format '{{.NCPU}}' 2>/dev/null || true)"
        case "$engine_mem" in
            ''|*[!0-9]*) ;;
            *) awk -v mem="$engine_mem" -v cpu="$engine_cpu" \
                'BEGIN { printf "INFO  Docker engine limit: %.1f GiB across %s CPU\n", mem / 1073741824, cpu }' ;;
        esac
        docker stats --no-stream --format 'INFO  usage {{.Name}}: {{.MemUsage}} ({{.MemPerc}})' 2>/dev/null \
            | head -n 12
    fi

    require_components all
    for component in $COMPONENTS; do
        env_file="$(component_env "$component")"
        unit="$(component_unit "$component")"
        if [ -s "$env_file" ]; then
            mode="$(stat -c '%a' "$env_file" 2>/dev/null || printf 'unknown')"
            if [ "$mode" = "600" ]; then
                printf 'OK    %s env exists with mode 600\n' "$component"
            else
                printf 'WARN  %s env mode is %s (expected 600)\n' "$component" "$mode"
            fi
        else
            printf 'FAIL  %s env file is missing: %s\n' "$component" "$env_file"
            rc=1
        fi
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
                printf 'OK    %s is enabled at boot\n' "$component"
            else
                printf 'FAIL  %s is not enabled at boot\n' "$component"
                rc=1
            fi
        fi
    done

    return "$rc"
}

cmd_url() {
    require_components "$1"
    for component in $COMPONENTS; do
        case "$component" in
            aegis)
                public_url="$(env_value PUBLIC_BASE_URL "$SERVER_ENV")"
                [ -n "$public_url" ] || public_url="https://aegis.local"
                ui_port="$(env_value AEGIS_UI_PORT "$SERVER_ENV")"
                [ -n "$ui_port" ] || ui_port=3000
                printf 'Aegis dashboard: %s/  (local: http://localhost:%s)\n' \
                    "${public_url%/}" "$ui_port"
                ;;
            kraken)
                port="$(env_value KRAKEN_PORT_EXTERNAL "$KRAKEN_ENV")"
                [ -n "$port" ] || port=8001
                base="$(env_value KRAKEN_PUBLIC_BASE_PATH "$KRAKEN_ENV")"
                [ -n "$base" ] || base=""
                printf 'Kraken: http://127.0.0.1:%s%s/  (suite: via Aegis Caddy)\n' \
                    "$port" "${base%/}"
                ;;
            monitoring)
                grafana_port="$(env_value GRAFANA_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$grafana_port" ] || grafana_port=3001
                prom_port="$(env_value PROM_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$prom_port" ] || prom_port=9090
                alert_port="$(env_value ALERTMANAGER_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$alert_port" ] || alert_port=9093
                bind_address="$(env_value MONITORING_BIND_ADDRESS "$MONITORING_ENV")"
                [ -n "$bind_address" ] || bind_address=127.0.0.1
                grafana_root="$(env_value GRAFANA_ROOT_URL "$MONITORING_ENV")"
                [ -n "$grafana_root" ] || grafana_root="http://localhost:$grafana_port"
                case "$bind_address" in
                    0.0.0.0) connect_host=127.0.0.1 ;;
                    ::|::0) connect_host="[::1]" ;;
                    *:*) connect_host="[$bind_address]" ;;
                    *) connect_host="$bind_address" ;;
                esac
                printf 'Monitoring: Grafana %s/  (published on %s:%s)\n' \
                    "${grafana_root%/}" "$bind_address" "$grafana_port"
                printf 'Prometheus: http://%s:%s/  Alertmanager: http://%s:%s/\n' \
                    "$connect_host" "$prom_port" "$connect_host" "$alert_port"
                printf 'Monitoring bind address: %s (change with: sudo aegisctl configure monitoring)\n' \
                    "$bind_address"
                ;;
        esac
    done
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_http_url() {
    case "$1" in
        http://?*|https://?*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *" "*|*"	"*) return 1 ;;
    esac
    return 0
}

valid_bind_address() {
    case "$1" in
        ''|*[!0-9A-Fa-f:.]*) return 1 ;;
        *:*) return 0 ;;
    esac
    _vba_old_ifs="$IFS"
    IFS=.
    set -- $1
    IFS="$_vba_old_ifs"
    [ "$#" -eq 4 ] || return 1
    for _vba_octet in "$@"; do
        [ -n "$_vba_octet" ] && [ ${#_vba_octet} -le 3 ] || return 1
        case "$_vba_octet" in
            0|[1-9]*)
                [ "$_vba_octet" -le 255 ] || return 1
                ;;
            *) return 1 ;;
        esac
    done
    return 0
}

valid_base_path() {
    case "$1" in
        '') return 0 ;;
        /*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *" "*|*"	"*) return 1 ;;
    esac
    return 0
}

normalize_retention() {
    case "$1" in
        *[!0-9]*)
            _nr_value="${1%?}"
            _nr_unit="${1#$_nr_value}"
            case "$_nr_value" in
                ''|*[!0-9]*) return 1 ;;
            esac
            [ "$_nr_value" -ge 1 ] || return 1
            case "$_nr_unit" in
                s|m|h|d|w|y) ;;
                *) return 1 ;;
            esac
            [ ${#1} -le 10 ] || return 1
            printf '%s%s\n' "$_nr_value" "$_nr_unit"
            ;;
        '')
            return 1
            ;;
        *)
            [ ${#1} -le 6 ] || return 1
            [ "$1" -ge 1 ] || return 1
            printf '%sd\n' "$1"
            ;;
    esac
}

read_secret_file() {
    _rsf_file="$1"
    _rsf_label="$2"
    [ -r "$_rsf_file" ] || die "$_rsf_label file is not readable: $_rsf_file"
    _rsf_count="$(awk '{ sub(/\r$/, ""); if ($0 != "") n++ } END { print n + 0 }' "$_rsf_file")"
    [ "$_rsf_count" -eq 1 ] \
        || die "$_rsf_label file must contain exactly one non-empty line"
    _rsf_value="$(awk '{ sub(/\r$/, ""); if ($0 != "") { print; exit } }' "$_rsf_file")"
    case "$_rsf_value" in
        *" "*|*"	"*) die "$_rsf_label must not contain spaces or tabs" ;;
    esac
    printf '%s' "$_rsf_value"
}

valid_hostname() {
    host="$1"
    [ -n "$host" ] && [ ${#host} -le 253 ] || return 1
    case "$host" in
        .*|*.|*..*) return 1 ;;
    esac
    old_ifs="$IFS"
    IFS=.
    for label in $host; do
        [ -n "$label" ] && [ ${#label} -le 63 ] || {
            IFS="$old_ifs"
            return 1
        }
        case "$label" in
            -*|*-|*[!A-Za-z0-9-]*)
                IFS="$old_ifs"
                return 1
                ;;
        esac
    done
    IFS="$old_ifs"
    return 0
}

valid_email() {
    case "$1" in
        internal) return 0 ;;
        *[!A-Za-z0-9@._+-]*|*@*@*|@*|*@) return 1 ;;
    esac
    case "$1" in
        *@*.*) return 0 ;;
    esac
    return 1
}

is_local_domain() {
    case "$1" in
        localhost|*.local) return 0 ;;
    esac
    return 1
}

cmd_join() {
    case "${1:-}" in
        -h|--help)
            command_usage join
            return 0
            ;;
        "")
            ;;
        *)
            usage_error "unknown join option: $1"
            ;;
    esac
    require_components aegis
    require_components kraken
    [ -s "$SERVER_ENV" ] || die "Aegis env file is missing: $SERVER_ENV"
    [ -s "$KRAKEN_ENV" ] || die "Kraken env file is missing: $KRAKEN_ENV"
    helper="$AEGISCTL_WIRE_SCRIPT"
    if [ -z "$helper" ]; then
        for candidate in /usr/local/lib/aegis/suite-wire.sh \
                         /usr/local/lib/aegis/aegis-join.sh \
                         /usr/local/lib/aegis/kraken-join.sh; do
            if [ -x "$candidate" ]; then
                helper="$candidate"
                break
            fi
        done
    fi
    [ -n "$helper" ] && [ -x "$helper" ] \
        || die "join helper not found; reinstall the aegis and kraken packages"
    require_root join
    "$helper" || die "join helper failed"
    printf 'Joined Aegis and Kraken (SSO + signed ingest). Apply with: sudo aegisctl restart\n'
}

cmd_setup_token() {
    case "${1:-}" in
        -h|--help)
            command_usage setup-token
            return 0
            ;;
    esac
    require_root setup-token
    require_docker
    require_components "${1:-all}"
    for component in $COMPONENTS; do
        case "$component" in
            aegis)
                docker exec aegis-brain python -m app.admin setup-token \
                    || die "Aegis is not running; start it with: sudo aegisctl start aegis"
                ;;
            kraken)
                docker exec aegis-kraken python scripts/create_admin.py --setup-token \
                    || die "Kraken is not running; start it with: sudo aegisctl start kraken"
                ;;
            monitoring)
                ;;
        esac
    done
}

cmd_configure_aegis() {
    require_components aegis
    [ -s "$SERVER_ENV" ] || die "Aegis env file is missing: $SERVER_ENV"

    domain=""
    email=""
    port=""
    public_url=""
    restart=0
    changed=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --domain)
                [ "$#" -ge 2 ] || usage_error "--domain requires a hostname"
                domain="$2"
                changed=1
                shift 2
                ;;
            --email)
                [ "$#" -ge 2 ] || usage_error "--email requires an address"
                email="$2"
                changed=1
                shift 2
                ;;
            --port)
                [ "$#" -ge 2 ] || usage_error "--port requires a number"
                port="$2"
                changed=1
                shift 2
                ;;
            --public-url)
                [ "$#" -ge 2 ] || usage_error "--public-url requires an origin"
                public_url="$2"
                changed=1
                shift 2
                ;;
            --restart)
                restart=1
                shift
                ;;
            --no-restart)
                restart=0
                shift
                ;;
            -h|--help)
                command_usage configure
                return 0
                ;;
            *)
                usage_error "unknown configure option: $1"
                ;;
        esac
    done

    current_domain="$(env_value AEGIS_DOMAIN "$SERVER_ENV")"
    [ -n "$current_domain" ] || current_domain=aegis.local
    current_email="$(env_value ACME_EMAIL "$SERVER_ENV")"
    [ -n "$current_email" ] || current_email=internal
    current_port="$(env_value AEGIS_UI_PORT "$SERVER_ENV")"
    [ -n "$current_port" ] || current_port=3000
    current_public="$(env_value PUBLIC_BASE_URL "$SERVER_ENV")"
    [ -n "$current_public" ] || current_public="https://$current_domain"

    if [ "$changed" -eq 0 ]; then
        printf 'Aegis domain:  %s\n' "$current_domain"
        printf 'ACME email:   %s\n' "$current_email"
        printf 'Public URL:   %s\n' "${current_public%/}"
        printf 'Local URL:    http://localhost:%s\n' "$current_port"
        return 0
    fi

    require_root configure

    new_domain="${domain:-$current_domain}"
    new_email="${email:-$current_email}"
    new_port="${port:-$current_port}"
    new_public="${public_url:-$current_public}"

    if [ -n "$public_url" ] && [ -z "$domain" ]; then
        derived="${new_public#*://}"
        derived="${derived%%/*}"
        derived="${derived%%:*}"
        [ -n "$derived" ] || usage_error "cannot derive a hostname from $new_public"
        new_domain="$derived"
    elif [ -n "$domain" ] && [ -z "$public_url" ]; then
        new_public="https://$new_domain"
    fi

    valid_hostname "$new_domain" \
        || usage_error "invalid hostname: $new_domain"
    valid_email "$new_email" \
        || usage_error "invalid email: $new_email"
    if ! is_local_domain "$new_domain" && [ "$new_email" = "internal" ]; then
        usage_error "a public FQDN requires a real ACME email"
    fi
    case "$new_port" in
        ''|*[!0-9]*)
            usage_error "invalid port: $new_port"
            ;;
    esac
    [ "$new_port" -ge 1 ] && [ "$new_port" -le 65535 ] \
        || usage_error "port must be between 1 and 65535"

    case "$new_public" in
        http://*|https://*) ;;
        *) usage_error "public URL must start with http:// or https://" ;;
    esac
    new_public="${new_public%/}"
    public_host="${new_public#*://}"
    public_host="${public_host%%/*}"
    public_host="${public_host%%:*}"
    [ "$public_host" = "$new_domain" ] \
        || usage_error "public URL host $public_host does not match AEGIS_DOMAIN $new_domain"

    if [ "$new_port" != "$current_port" ] \
        && command -v aegisctl_port_in_use >/dev/null 2>&1 \
        && aegisctl_port_in_use "$new_port"; then
        die "port $new_port is already in use; stop the other process or choose another port"
    fi

    aegisctl_set_env AEGIS_DOMAIN "$new_domain" "$SERVER_ENV"
    aegisctl_set_env ACME_EMAIL "$new_email" "$SERVER_ENV"
    aegisctl_set_env AEGIS_UI_PORT "$new_port" "$SERVER_ENV"
    aegisctl_set_env PUBLIC_BASE_URL "$new_public" "$SERVER_ENV"
    aegisctl_add_origins "$SERVER_ENV" "https://$new_domain" \
        "http://localhost:$new_port" "http://localhost:5173" "$new_public"
    chmod 0600 "$SERVER_ENV"
    chown root:root "$SERVER_ENV" 2>/dev/null || true

    printf 'Configured Aegis: %s (local http://localhost:%s)\n' \
        "$new_public" "$new_port"

    if [ "$restart" -eq 1 ]; then
        require_systemd
        require_docker
        systemctl restart "$SERVER_UNIT" || die "systemctl restart $SERVER_UNIT failed"
        printf 'Restarted %s\n' "$SERVER_UNIT"
    else
        printf 'Apply with: sudo aegisctl restart aegis\n'
    fi
}

connect_host_for_bind() {
    case "$1" in
        0.0.0.0) printf '127.0.0.1\n' ;;
        ::|::0) printf '[::1]\n' ;;
        *:*) printf '[%s]\n' "$1" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

cmd_configure_monitoring() {
    require_components monitoring
    [ -s "$MONITORING_ENV" ] || die "monitoring env file is missing: $MONITORING_ENV"

    _cm_bind=""
    _cm_grafana_port=""
    _cm_prom_port=""
    _cm_alert_port=""
    _cm_grafana_url=""
    _cm_retention=""
    _cm_grafana_password_file=""
    _cm_restart=-1
    _cm_changed=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --bind-address)
                [ "$#" -ge 2 ] || usage_error "--bind-address requires an IP address"
                _cm_bind="$2"
                _cm_changed=1
                shift 2
                ;;
            --grafana-port)
                [ "$#" -ge 2 ] || usage_error "--grafana-port requires a port"
                _cm_grafana_port="$2"
                _cm_changed=1
                shift 2
                ;;
            --prometheus-port)
                [ "$#" -ge 2 ] || usage_error "--prometheus-port requires a port"
                _cm_prom_port="$2"
                _cm_changed=1
                shift 2
                ;;
            --alertmanager-port)
                [ "$#" -ge 2 ] || usage_error "--alertmanager-port requires a port"
                _cm_alert_port="$2"
                _cm_changed=1
                shift 2
                ;;
            --grafana-url)
                [ "$#" -ge 2 ] || usage_error "--grafana-url requires an http(s) URL"
                _cm_grafana_url="$2"
                _cm_changed=1
                shift 2
                ;;
            --retention)
                [ "$#" -ge 2 ] || usage_error "--retention requires a value such as 30d"
                _cm_retention="$2"
                _cm_changed=1
                shift 2
                ;;
            --grafana-password-file)
                [ "$#" -ge 2 ] || usage_error "--grafana-password-file requires a file"
                _cm_grafana_password_file="$2"
                _cm_changed=1
                shift 2
                ;;
            --restart)
                _cm_restart=1
                shift
                ;;
            --no-restart)
                _cm_restart=0
                shift
                ;;
            -h|--help)
                command_usage configure
                return 0
                ;;
            *)
                usage_error "unknown monitoring configure option: $1"
                ;;
        esac
    done

    _cm_cur_bind="$(env_value MONITORING_BIND_ADDRESS "$MONITORING_ENV")"
    [ -n "$_cm_cur_bind" ] || _cm_cur_bind=127.0.0.1
    _cm_cur_grafana_port="$(env_value GRAFANA_PORT_EXTERNAL "$MONITORING_ENV")"
    [ -n "$_cm_cur_grafana_port" ] || _cm_cur_grafana_port=3001
    _cm_cur_prom_port="$(env_value PROM_PORT_EXTERNAL "$MONITORING_ENV")"
    [ -n "$_cm_cur_prom_port" ] || _cm_cur_prom_port=9090
    _cm_cur_alert_port="$(env_value ALERTMANAGER_PORT_EXTERNAL "$MONITORING_ENV")"
    [ -n "$_cm_cur_alert_port" ] || _cm_cur_alert_port=9093
    _cm_cur_root="$(env_value GRAFANA_ROOT_URL "$MONITORING_ENV")"
    [ -n "$_cm_cur_root" ] || _cm_cur_root="http://localhost:$_cm_cur_grafana_port"
    _cm_cur_retention="$(env_value PROM_RETENTION_DAYS "$MONITORING_ENV")"
    [ -n "$_cm_cur_retention" ] || _cm_cur_retention=14d

    if [ "$_cm_changed" -eq 0 ]; then
        printf 'Monitoring bind address: %s\n' "$_cm_cur_bind"
        printf 'Grafana URL:  %s/\n' "${_cm_cur_root%/}"
        printf 'Grafana port: %s  Prometheus port: %s  Alertmanager port: %s\n' \
            "$_cm_cur_grafana_port" "$_cm_cur_prom_port" "$_cm_cur_alert_port"
        printf 'Prometheus retention: %s\n' "$_cm_cur_retention"
        printf 'Grafana admin: %s (password hidden; run: sudo aegisctl credentials monitoring)\n' \
            "$(env_value GRAFANA_ADMIN_USER "$MONITORING_ENV")"
        return 0
    fi

    require_root configure
    command -v aegisctl_set_env >/dev/null 2>&1 \
        || die "env helper missing; reinstall the server package"

    _cm_new_bind="${_cm_bind:-$_cm_cur_bind}"
    valid_bind_address "$_cm_new_bind" \
        || usage_error "invalid bind address: $_cm_new_bind"
    _cm_new_grafana_port="${_cm_grafana_port:-$_cm_cur_grafana_port}"
    _cm_new_prom_port="${_cm_prom_port:-$_cm_cur_prom_port}"
    _cm_new_alert_port="${_cm_alert_port:-$_cm_cur_alert_port}"
    valid_port "$_cm_new_grafana_port" \
        || usage_error "Grafana port must be between 1 and 65535"
    valid_port "$_cm_new_prom_port" \
        || usage_error "Prometheus port must be between 1 and 65535"
    valid_port "$_cm_new_alert_port" \
        || usage_error "Alertmanager port must be between 1 and 65535"
    [ "$_cm_new_grafana_port" != "$_cm_new_prom_port" ] \
        && [ "$_cm_new_grafana_port" != "$_cm_new_alert_port" ] \
        && [ "$_cm_new_prom_port" != "$_cm_new_alert_port" ] \
        || usage_error "monitoring ports must be different"

    if [ -n "$_cm_grafana_url" ]; then
        valid_http_url "$_cm_grafana_url" \
            || usage_error "Grafana URL must start with http:// or https:// and have no spaces"
        _cm_new_root="${_cm_grafana_url%/}"
    else
        _cm_new_root="$_cm_cur_root"
        if [ "$_cm_new_grafana_port" != "$_cm_cur_grafana_port" ] \
            && [ "$_cm_cur_root" = "http://localhost:$_cm_cur_grafana_port" ]; then
            _cm_new_root="http://localhost:$_cm_new_grafana_port"
        fi
    fi
    if [ -n "$_cm_retention" ]; then
        _cm_new_retention="$(normalize_retention "$_cm_retention")" \
            || usage_error "invalid retention: $_cm_retention (use days or a value like 12h, 30d, 4w)"
    else
        _cm_new_retention="$_cm_cur_retention"
    fi
    if [ -n "$_cm_grafana_password_file" ]; then
        _cm_gpassword="$(read_secret_file "$_cm_grafana_password_file" "Grafana password")" \
            || exit $?
        [ ${#_cm_gpassword} -ge 12 ] \
            || usage_error "Grafana password must be at least 12 characters"
    fi

    aegisctl_set_env MONITORING_BIND_ADDRESS "$_cm_new_bind" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    aegisctl_set_env GRAFANA_PORT_EXTERNAL "$_cm_new_grafana_port" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    aegisctl_set_env PROM_PORT_EXTERNAL "$_cm_new_prom_port" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    aegisctl_set_env ALERTMANAGER_PORT_EXTERNAL "$_cm_new_alert_port" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    aegisctl_set_env GRAFANA_ROOT_URL "$_cm_new_root" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    aegisctl_set_env PROM_RETENTION_DAYS "$_cm_new_retention" "$MONITORING_ENV" \
        || die "cannot update $MONITORING_ENV"
    if [ -n "$_cm_grafana_password_file" ]; then
        aegisctl_set_env GRAFANA_ADMIN_PASSWORD "$_cm_gpassword" "$MONITORING_ENV" \
            || die "cannot update $MONITORING_ENV"
    fi
    chmod 0600 "$MONITORING_ENV"
    chown root:root "$MONITORING_ENV" 2>/dev/null || true

    printf 'Configured monitoring: bind %s, Grafana %s/ (port %s), Prometheus %s, Alertmanager %s, retention %s\n' \
        "$_cm_new_bind" "$_cm_new_root" "$_cm_new_grafana_port" \
        "$_cm_new_prom_port" "$_cm_new_alert_port" "$_cm_new_retention"
    if [ -n "$_cm_grafana_password_file" ]; then
        printf 'Grafana admin password updated.\n'
    fi
    case "$_cm_new_bind" in
        127.0.0.1|::1) ;;
        *)
            printf 'Warning: monitoring ports are published on %s; expose them only on a VPN/trusted network or behind an authenticated TLS proxy.\n' \
                "$_cm_new_bind" >&2
            ;;
    esac

    if [ "$_cm_restart" -eq 1 ]; then
        require_systemd
        require_docker
        systemctl restart "$MONITORING_UNIT" \
            || die "systemctl restart $MONITORING_UNIT failed"
        printf 'Restarted %s\n' "$MONITORING_UNIT"
    else
        printf 'Apply with: sudo aegisctl restart monitoring\n'
    fi
}

cmd_configure_kraken() {
    require_components kraken
    [ -s "$KRAKEN_ENV" ] || die "Kraken env file is missing: $KRAKEN_ENV"

    _kc_port=""
    _kc_base_path=""
    _kc_base_path_set=0
    _kc_ingest_url=""
    _kc_cape_url=""
    _kc_cape_token_file=""
    _kc_cape_machine=""
    _kc_cape_machine_set=0
    _kc_cape_poll=""
    _kc_detonation_url=""
    _kc_detonation_token_file=""
    _kc_timeout=""
    _kc_native=0
    _kc_disable=0
    _kc_restart=-1
    _kc_changed=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --port)
                [ "$#" -ge 2 ] || usage_error "--port requires a port"
                _kc_port="$2"
                _kc_changed=1
                shift 2
                ;;
            --public-base-path)
                [ "$#" -ge 2 ] || usage_error "--public-base-path requires a path or empty string"
                _kc_base_path="$2"
                _kc_base_path_set=1
                _kc_changed=1
                shift 2
                ;;
            --ingest-url)
                [ "$#" -ge 2 ] || usage_error "--ingest-url requires an http(s) URL"
                _kc_ingest_url="$2"
                _kc_changed=1
                shift 2
                ;;
            --cape-url)
                [ "$#" -ge 2 ] || usage_error "--cape-url requires an http(s) URL"
                _kc_cape_url="$2"
                _kc_changed=1
                shift 2
                ;;
            --cape-token-file)
                [ "$#" -ge 2 ] || usage_error "--cape-token-file requires a file"
                _kc_cape_token_file="$2"
                _kc_changed=1
                shift 2
                ;;
            --cape-machine)
                [ "$#" -ge 2 ] || usage_error "--cape-machine requires a value (may be empty)"
                _kc_cape_machine="$2"
                _kc_cape_machine_set=1
                _kc_changed=1
                shift 2
                ;;
            --cape-poll-interval)
                [ "$#" -ge 2 ] || usage_error "--cape-poll-interval requires seconds"
                _kc_cape_poll="$2"
                _kc_changed=1
                shift 2
                ;;
            --detonation-url)
                [ "$#" -ge 2 ] || usage_error "--detonation-url requires an http(s) URL"
                _kc_detonation_url="$2"
                _kc_changed=1
                shift 2
                ;;
            --detonation-token-file)
                [ "$#" -ge 2 ] || usage_error "--detonation-token-file requires a file"
                _kc_detonation_token_file="$2"
                _kc_changed=1
                shift 2
                ;;
            --detonation-timeout)
                [ "$#" -ge 2 ] || usage_error "--detonation-timeout requires seconds"
                _kc_timeout="$2"
                _kc_changed=1
                shift 2
                ;;
            --native)
                _kc_native=1
                _kc_changed=1
                shift
                ;;
            --disable-cape|--disable-detonation)
                _kc_disable=1
                _kc_changed=1
                shift
                ;;
            --restart)
                _kc_restart=1
                shift
                ;;
            --no-restart)
                _kc_restart=0
                shift
                ;;
            -h|--help)
                command_usage configure
                return 0
                ;;
            *)
                usage_error "unknown kraken configure option: $1"
                ;;
        esac
    done

    _kc_cur_port="$(env_value KRAKEN_PORT_EXTERNAL "$KRAKEN_ENV")"
    [ -n "$_kc_cur_port" ] || _kc_cur_port=8001
    _kc_cur_base="$(env_value KRAKEN_PUBLIC_BASE_PATH "$KRAKEN_ENV")"
    _kc_cur_ingest="$(env_value KRAKEN_INGEST_URL "$KRAKEN_ENV")"
    _kc_cur_enabled="$(env_value KRAKEN_DETONATION_ENABLED "$KRAKEN_ENV")"
    [ -n "$_kc_cur_enabled" ] || _kc_cur_enabled=false
    _kc_cur_provider="$(env_value KRAKEN_DETONATION_PROVIDER "$KRAKEN_ENV")"
    [ -n "$_kc_cur_provider" ] || _kc_cur_provider=native
    _kc_cur_cape_url="$(env_value KRAKEN_CAPE_URL "$KRAKEN_ENV")"
    _kc_cur_cape_machine="$(env_value KRAKEN_CAPE_MACHINE "$KRAKEN_ENV")"
    _kc_cur_det_url="$(env_value KRAKEN_DETONATION_URL "$KRAKEN_ENV")"
    _kc_cur_timeout="$(env_value KRAKEN_DETONATION_TIMEOUT_S "$KRAKEN_ENV")"
    [ -n "$_kc_cur_timeout" ] || _kc_cur_timeout=120

    if [ "$_kc_changed" -eq 0 ]; then
        printf 'Kraken port: %s\n' "$_kc_cur_port"
        printf 'Public base path: %s\n' "${_kc_cur_base:-/}"
        printf 'Ingest URL: %s\n' "${_kc_cur_ingest:-(not set)}"
        if [ "$_kc_cur_enabled" = "true" ] && [ "$_kc_cur_provider" = "cape" ]; then
            printf 'Detonation: CAPEv2 (%s)%s\n' "${_kc_cur_cape_url:-(URL not set)}" \
                "$([ -n "$_kc_cur_cape_machine" ] && printf ' machine %s' "$_kc_cur_cape_machine")"
        elif [ "$_kc_cur_enabled" = "true" ] && [ "$_kc_cur_provider" = "http" ]; then
            printf 'Detonation: HTTP (%s)\n' "${_kc_cur_det_url:-(URL not set)}"
        elif [ "$_kc_cur_enabled" = "true" ]; then
            printf 'Detonation: Kraken native (QEMU/KVM)\n'
        else
            printf 'Detonation: disabled\n'
        fi
        printf 'Detonation timeout: %ss\n' "$_kc_cur_timeout"
        return 0
    fi

    if [ "$_kc_disable" -eq 1 ] \
        && { [ -n "$_kc_cape_url" ] || [ -n "$_kc_cape_token_file" ] \
            || [ "$_kc_cape_machine_set" -eq 1 ] || [ -n "$_kc_cape_poll" ] \
            || [ -n "$_kc_detonation_url" ] || [ -n "$_kc_detonation_token_file" ] \
            || [ -n "$_kc_timeout" ]; }; then
        usage_error "--disable-* cannot be combined with detonation endpoint options"
    fi
    if [ -n "$_kc_cape_url" ] && [ -n "$_kc_detonation_url" ]; then
        usage_error "use --cape-url or --detonation-url, not both"
    fi
    if [ "$_kc_native" -eq 1 ] \
        && { [ "$_kc_disable" -eq 1 ] || [ -n "$_kc_cape_url" ] || [ -n "$_kc_cape_token_file" ] \
            || [ "$_kc_cape_machine_set" -eq 1 ] || [ -n "$_kc_cape_poll" ] \
            || [ -n "$_kc_detonation_url" ] || [ -n "$_kc_detonation_token_file" ]; }; then
        usage_error "use --native, --cape-url or --detonation-url, not together"
    fi

    require_root configure
    command -v aegisctl_set_env >/dev/null 2>&1 \
        || die "env helper missing; reinstall the server package"

    _kc_new_port="${_kc_port:-$_kc_cur_port}"
    if [ -n "$_kc_port" ]; then
        valid_port "$_kc_new_port" \
            || usage_error "port must be between 1 and 65535"
    fi
    _kc_new_base="$_kc_cur_base"
    if [ "$_kc_base_path_set" -eq 1 ]; then
        valid_base_path "$_kc_base_path" \
            || usage_error "public base path must be empty or start with / and contain no spaces"
        _kc_new_base="$_kc_base_path"
        [ "$_kc_new_base" = "/" ] && _kc_new_base=""
        while [ -n "$_kc_new_base" ] && [ "${_kc_new_base%/}" != "$_kc_new_base" ]; do
            _kc_new_base="${_kc_new_base%/}"
        done
    fi
    if [ -n "$_kc_ingest_url" ]; then
        valid_http_url "$_kc_ingest_url" \
            || usage_error "ingest URL must start with http:// or https:// and have no spaces"
        _kc_ingest_url="${_kc_ingest_url%/}"
    fi
    if [ -n "$_kc_cape_url" ]; then
        valid_http_url "$_kc_cape_url" \
            || usage_error "CAPE URL must start with http:// or https:// and have no spaces"
        _kc_cape_url="${_kc_cape_url%/}"
    fi
    if [ -n "$_kc_detonation_url" ]; then
        valid_http_url "$_kc_detonation_url" \
            || usage_error "detonation URL must start with http:// or https:// and have no spaces"
        _kc_detonation_url="${_kc_detonation_url%/}"
    fi
    if [ -n "$_kc_cape_poll" ]; then
        case "$_kc_cape_poll" in
            ''|*[!0-9]*) usage_error "CAPE poll interval must be an integer number of seconds" ;;
        esac
        [ "$_kc_cape_poll" -ge 1 ] && [ "$_kc_cape_poll" -le 3600 ] \
            || usage_error "CAPE poll interval must be between 1 and 3600 seconds"
    fi
    if [ -n "$_kc_timeout" ]; then
        case "$_kc_timeout" in
            ''|*[!0-9]*) usage_error "detonation timeout must be an integer number of seconds" ;;
        esac
        [ "$_kc_timeout" -ge 5 ] && [ "$_kc_timeout" -le 3600 ] \
            || usage_error "detonation timeout must be between 5 and 3600 seconds"
    fi

    _kc_cape_token=""
    [ -z "$_kc_cape_token_file" ] \
        || { _kc_cape_token="$(read_secret_file "$_kc_cape_token_file" "CAPE token")" || exit $?; }
    _kc_det_token=""
    [ -z "$_kc_detonation_token_file" ] \
        || { _kc_det_token="$(read_secret_file "$_kc_detonation_token_file" "detonation token")" || exit $?; }

    _kc_mode=""
    if [ "$_kc_disable" -eq 1 ]; then
        _kc_mode=disable
    elif [ "$_kc_native" -eq 1 ]; then
        _kc_mode=native
    elif [ -n "$_kc_cape_url" ] || [ -n "$_kc_cape_token_file" ] \
        || [ "$_kc_cape_machine_set" -eq 1 ] || [ -n "$_kc_cape_poll" ]; then
        _kc_mode=cape
    elif [ -n "$_kc_detonation_url" ] || [ -n "$_kc_detonation_token_file" ]; then
        _kc_mode=http
    fi

    if [ "$_kc_port" != "" ]; then
        aegisctl_set_env KRAKEN_PORT_EXTERNAL "$_kc_new_port" "$KRAKEN_ENV" \
            || die "cannot update $KRAKEN_ENV"
    fi
    if [ "$_kc_base_path_set" -eq 1 ]; then
        aegisctl_set_env KRAKEN_PUBLIC_BASE_PATH "$_kc_new_base" "$KRAKEN_ENV" \
            || die "cannot update $KRAKEN_ENV"
    fi
    if [ -n "$_kc_ingest_url" ]; then
        aegisctl_set_env KRAKEN_INGEST_URL "$_kc_ingest_url" "$KRAKEN_ENV" \
            || die "cannot update $KRAKEN_ENV"
    fi
    if [ -n "$_kc_timeout" ] && [ "$_kc_mode" != "disable" ]; then
        aegisctl_set_env KRAKEN_DETONATION_TIMEOUT_S "$_kc_timeout" "$KRAKEN_ENV" \
            || die "cannot update $KRAKEN_ENV"
    fi

    case "$_kc_mode" in
        disable)
            aegisctl_set_env KRAKEN_DETONATION_ENABLED false "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            aegisctl_set_env KRAKEN_DETONATION_PROVIDER native "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            ;;
        native)
            aegisctl_set_env KRAKEN_DETONATION_ENABLED true "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            aegisctl_set_env KRAKEN_DETONATION_PROVIDER native "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            ;;
        cape)
            _kc_eff_cape_url="${_kc_cape_url:-$_kc_cur_cape_url}"
            [ -n "$_kc_eff_cape_url" ] \
                || usage_error "--cape-url is required to enable CAPEv2 detonation"
            aegisctl_set_env KRAKEN_DETONATION_ENABLED true "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            aegisctl_set_env KRAKEN_DETONATION_PROVIDER cape "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            if [ -n "$_kc_cape_url" ]; then
                aegisctl_set_env KRAKEN_CAPE_URL "$_kc_cape_url" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            fi
            if [ -n "$_kc_cape_token" ]; then
                aegisctl_set_env KRAKEN_CAPE_API_TOKEN "$_kc_cape_token" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            elif [ -n "$_kc_cape_url" ] && [ "$_kc_cape_url" != "$_kc_cur_cape_url" ]; then
                # Do not send an old token to a different endpoint.
                aegisctl_set_env KRAKEN_CAPE_API_TOKEN "" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
                printf 'Detonation URL changed without --cape-token-file; cleared the old CAPE token.\n'
            fi
            if [ "$_kc_cape_machine_set" -eq 1 ]; then
                aegisctl_set_env KRAKEN_CAPE_MACHINE "$_kc_cape_machine" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            fi
            if [ -n "$_kc_cape_poll" ]; then
                aegisctl_set_env KRAKEN_CAPE_POLL_INTERVAL_S "$_kc_cape_poll" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            fi
            ;;
        http)
            _kc_eff_det_url="${_kc_detonation_url:-$_kc_cur_det_url}"
            [ -n "$_kc_eff_det_url" ] \
                || usage_error "--detonation-url is required to enable HTTP detonation"
            if [ "$_kc_cur_provider" = "cape" ] && [ -z "$_kc_detonation_url" ]; then
                usage_error "--detonation-url is required when switching Kraken from CAPEv2 to HTTP detonation"
            fi
            aegisctl_set_env KRAKEN_DETONATION_ENABLED true "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            aegisctl_set_env KRAKEN_DETONATION_PROVIDER http "$KRAKEN_ENV" \
                || die "cannot update $KRAKEN_ENV"
            if [ -n "$_kc_detonation_url" ]; then
                aegisctl_set_env KRAKEN_DETONATION_URL "$_kc_detonation_url" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            fi
            if [ -n "$_kc_det_token" ]; then
                aegisctl_set_env KRAKEN_DETONATION_TOKEN "$_kc_det_token" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
            elif [ -n "$_kc_detonation_url" ] \
                && [ "$_kc_detonation_url" != "$_kc_cur_det_url" ]; then
                aegisctl_set_env KRAKEN_DETONATION_TOKEN "" "$KRAKEN_ENV" \
                    || die "cannot update $KRAKEN_ENV"
                printf 'Detonation URL changed without --detonation-token-file; cleared the old detonation token.\n'
            fi
            ;;
        "")
            ;;
    esac

    chmod 0600 "$KRAKEN_ENV"
    chown root:root "$KRAKEN_ENV" 2>/dev/null || true

    _kc_show_enabled="$(env_value KRAKEN_DETONATION_ENABLED "$KRAKEN_ENV")"
    _kc_show_provider="$(env_value KRAKEN_DETONATION_PROVIDER "$KRAKEN_ENV")"
    printf 'Configured Kraken: port %s, base path %s, ingest %s\n' \
        "$(env_value KRAKEN_PORT_EXTERNAL "$KRAKEN_ENV")" \
        "$(env_value KRAKEN_PUBLIC_BASE_PATH "$KRAKEN_ENV")" \
        "$(env_value KRAKEN_INGEST_URL "$KRAKEN_ENV")"
    if [ "$_kc_show_enabled" = "true" ] && [ "$_kc_show_provider" = "cape" ]; then
        printf 'Detonation: CAPEv2 %s (token %s)\n' \
            "$(env_value KRAKEN_CAPE_URL "$KRAKEN_ENV")" \
            "$([ -n "$(env_value KRAKEN_CAPE_API_TOKEN "$KRAKEN_ENV")" ] && printf 'set' || printf 'empty')"
    elif [ "$_kc_show_enabled" = "true" ] && [ "$_kc_show_provider" = "http" ]; then
        printf 'Detonation: HTTP %s (token %s)\n' \
            "$(env_value KRAKEN_DETONATION_URL "$KRAKEN_ENV")" \
            "$([ -n "$(env_value KRAKEN_DETONATION_TOKEN "$KRAKEN_ENV")" ] && printf 'set' || printf 'empty')"
    elif [ "$_kc_show_enabled" = "true" ]; then
        printf 'Detonation: Kraken native (QEMU/KVM)\n'
    else
        printf 'Detonation: disabled\n'
    fi

    if [ "$_kc_restart" -eq 1 ]; then
        require_systemd
        require_docker
        systemctl restart "$KRAKEN_UNIT" \
            || die "systemctl restart $KRAKEN_UNIT failed"
        printf 'Restarted %s\n' "$KRAKEN_UNIT"
    else
        printf 'Apply with: sudo aegisctl restart kraken\n'
    fi
}

cmd_credentials() {
    require_root credentials
    require_components "${1:-all}"
    for component in $COMPONENTS; do
        case "$component" in
            aegis)
                public_url="$(env_value PUBLIC_BASE_URL "$SERVER_ENV")"
                [ -n "$public_url" ] || public_url="https://aegis.local"
                ui_port="$(env_value AEGIS_UI_PORT "$SERVER_ENV")"
                [ -n "$ui_port" ] || ui_port=3000
                printf 'Aegis dashboard: %s/  (local: http://127.0.0.1:%s)\n' \
                    "${public_url%/}" "$ui_port"
                printf 'Aegis API key: %s\n' "$(env_value AEGIS_API_KEY "$SERVER_ENV")"
                printf 'Aegis agent enrollment key: %s\n' \
                    "$(env_value AGENT_ENROLL_KEY "$SERVER_ENV")"
                printf 'Aegis first admin: sudo aegisctl setup-token aegis (no default password)\n'
                ;;
            kraken)
                port="$(env_value KRAKEN_PORT_EXTERNAL "$KRAKEN_ENV")"
                [ -n "$port" ] || port=8001
                base="$(env_value KRAKEN_PUBLIC_BASE_PATH "$KRAKEN_ENV")"
                printf 'Kraken UI/API: http://127.0.0.1:%s%s/\n' "$port" "${base%/}"
                printf 'Kraken first admin (standalone): sudo aegisctl setup-token kraken\n'
                printf 'Kraken via Aegis SSO: open the Aegis dashboard and choose Kraken\n'
                ;;
            monitoring)
                grafana_port="$(env_value GRAFANA_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$grafana_port" ] || grafana_port=3001
                prom_port="$(env_value PROM_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$prom_port" ] || prom_port=9090
                alert_port="$(env_value ALERTMANAGER_PORT_EXTERNAL "$MONITORING_ENV")"
                [ -n "$alert_port" ] || alert_port=9093
                bind_address="$(env_value MONITORING_BIND_ADDRESS "$MONITORING_ENV")"
                [ -n "$bind_address" ] || bind_address=127.0.0.1
                connect_host="$(connect_host_for_bind "$bind_address")"
                grafana_root="$(env_value GRAFANA_ROOT_URL "$MONITORING_ENV")"
                [ -n "$grafana_root" ] || grafana_root="http://localhost:$grafana_port"
                grafana_user="$(env_value GRAFANA_ADMIN_USER "$MONITORING_ENV")"
                grafana_password="$(env_value GRAFANA_ADMIN_PASSWORD "$MONITORING_ENV")"
                printf 'Monitoring Grafana: %s/  (local: http://%s:%s/)\n' \
                    "${grafana_root%/}" "$connect_host" "$grafana_port"
                printf 'Grafana admin user: %s\n' "${grafana_user:-admin}"
                printf 'Grafana admin password: %s\n' \
                    "${grafana_password:-(not set; configure monitoring --grafana-password-file FILE)}"
                printf 'Prometheus: http://%s:%s/  Alertmanager: http://%s:%s/\n' \
                    "$connect_host" "$prom_port" "$connect_host" "$alert_port"
                printf 'Monitoring bind address: %s\n' "$bind_address"
                ;;
        esac
    done
}

cmd_configure() {
    _cfg_component="${1:-aegis}"
    [ "$#" -gt 0 ] && shift
    case "${1:-}" in
        -h|--help)
            command_usage configure
            return 0
            ;;
    esac
    case "$_cfg_component" in
        aegis|all) cmd_configure_aegis "$@" ;;
        kraken) cmd_configure_kraken "$@" ;;
        monitoring) cmd_configure_monitoring "$@" ;;
        *) usage_error "unknown component: $_cfg_component (use aegis, kraken, or monitoring)" ;;
    esac
}

latest_version() {
    command -v curl >/dev/null 2>&1 \
        || die "curl is required to resolve the latest release; use --version or --from"
    final_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$AEGISCTL_LATEST_URL" 2>/dev/null || true)"
    case "$final_url" in
        */tag/v[0-9]*.[0-9]*.[0-9]*) ;;
        *) die "cannot resolve the latest release from $AEGISCTL_LATEST_URL" ;;
    esac
    version="${final_url##*/tag/v}"
    normalize_version "$version" \
        || die "latest release has an invalid version: $version"
}

normalize_version() {
    value="${1#v}"
    valid_version "$value" || return 1
    printf '%s\n' "$value"
}

valid_version() {
    case "$1" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *[!0-9.]*|.*|*..*|*.) return 1 ;;
    esac
    return 0
}

update_edition() {
    if dpkg-query -W -f='${Status}' aegis-suite 2>/dev/null | grep -q 'install ok installed'; then
        printf 'suite\n'
    elif installed aegis && installed kraken; then
        printf 'both\n'
    elif installed aegis; then
        printf 'aegis\n'
    elif installed kraken; then
        printf 'kraken\n'
    else
        die "no installed server component found"
    fi
}

update_current_version() {
    package="$1"
    dpkg-query -W -f='${Version}' "$package" 2>/dev/null || true
}

cmd_update() {
    target=""
    source=""
    check=0
    latest=0
    assume_yes=0
    dry_run=0
    restart=1
    allow_downgrade=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || usage_error "--version requires a version"
                target="$2"
                shift 2
                ;;
            --from)
                [ "$#" -ge 2 ] || usage_error "--from requires a directory or URL"
                source="$2"
                shift 2
                ;;
            --latest)
                latest=1
                shift
                ;;
            --check)
                check=1
                shift
                ;;
            --allow-downgrade)
                allow_downgrade=1
                shift
                ;;
            --no-restart)
                restart=0
                shift
                ;;
            --yes)
                assume_yes=1
                shift
                ;;
            --dry-run)
                dry_run=1
                shift
                ;;
            -h|--help)
                command_usage update
                return 0
                ;;
            *)
                usage_error "unknown update option: $1"
                ;;
        esac
    done

    if [ -n "$target" ] && [ "$latest" -eq 1 ]; then
        usage_error "use --version or --latest, not both"
    fi
    if [ -z "$target" ]; then
        if [ -n "$source" ]; then
            usage_error "--from requires --version so the release is unambiguous"
        fi
        target="$(latest_version)"
    fi
    target="$(normalize_version "$target")" \
        || usage_error "invalid version: $target (expected MAJOR.MINOR.PATCH)"

    edition="$(update_edition)"
    case "$edition" in
        aegis) current="$(update_current_version aegis)" ;;
        kraken) current="$(update_current_version kraken)" ;;
        both) current="$(update_current_version aegis)" ;;
        suite) current="$(update_current_version aegis-suite)" ;;
    esac
    [ -n "$current" ] \
        || die "cannot determine the installed package version"
    current="$(normalize_version "$current")" \
        || die "installed package has an invalid version: $current"

    if [ "$check" -eq 1 ]; then
        printf 'Installed: %s %s\n' "$edition" "$current"
        printf 'Target:    %s %s\n' "$edition" "$target"
        if dpkg --compare-versions "$target" lt "$current"; then
            printf 'Target is older; use --allow-downgrade and a verified database backup.\n'
        fi
        return 0
    fi

    if dpkg --compare-versions "$target" lt "$current" \
        && [ "$allow_downgrade" -ne 1 ]; then
        die "refusing to downgrade from $current to $target without --allow-downgrade and a verified database backup"
    fi

    case "$edition" in
        aegis) packages="aegis_${target}_amd64.deb" ;;
        kraken) packages="kraken_${target}_amd64.deb" ;;
        both) packages="aegis_${target}_amd64.deb kraken_${target}_amd64.deb" ;;
        suite) packages="aegis-suite_${target}_all.deb aegis_${target}_amd64.deb kraken_${target}_amd64.deb" ;;
    esac

    source_dir=""
    source_base=""
    if [ -n "$source" ]; then
        case "$source" in
            http://*|https://*) source_base="${source%/}" ;;
            *) [ -d "$source" ] || die "--from is neither an existing directory nor an http(s) URL: $source"; source_dir="$source" ;;
        esac
    else
        source_base="$AEGISCTL_UPDATE_BASE_URL/v$target"
    fi

    printf 'Update: %s %s -> %s\n' "$edition" "$current" "$target"
    printf 'Packages: %s\n' "$packages"
    [ -n "$source_dir" ] && printf 'Source: %s\n' "$source_dir"
    [ -n "$source_base" ] && printf 'Source: %s\n' "$source_base"

    if [ "$dry_run" -eq 1 ]; then
        printf 'Dry run: no packages changed.\n'
        return 0
    fi

    require_root update
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
    if [ -n "$source_base" ]; then
        command -v curl >/dev/null 2>&1 || die "curl is required from a release URL"
    fi

    UPDATE_TMP="$(mktemp -d)"
    set --
    for package in $packages; do
        if [ -n "$source_dir" ]; then
            artifact="$source_dir/$package"
            sidecar="$artifact.sha256"
        else
            artifact="$UPDATE_TMP/$package"
            sidecar="$artifact.sha256"
            curl -fsSL "$source_base/$package" -o "$artifact" \
                || die "download failed: $source_base/$package"
            curl -fsSL "$source_base/$package.sha256" -o "$sidecar" \
                || die "checksum download failed: $source_base/$package.sha256"
        fi
        [ -f "$artifact" ] || die "release package not found: $artifact"
        [ -f "$sidecar" ] || die "SHA-256 sidecar not found: $sidecar"
        expected="$(awk 'NR == 1 {print $1}' "$sidecar" | tr -d '\r')"
        actual="$(sha256sum "$artifact" | awk '{print $1}')"
        case "$expected" in
            [0-9A-Fa-f][0-9A-Fa-f]*) ;;
            *) die "invalid SHA-256 sidecar: $sidecar" ;;
        esac
        [ "${#expected}" -eq 64 ] || die "invalid SHA-256 sidecar: $sidecar"
        [ "$actual" = "$expected" ] \
            || die "SHA-256 mismatch for $package (expected $expected, got $actual)"
        printf 'Verified %s\n' "$package"
        set -- "$@" "$artifact"
    done

    printf 'Install: %s\n' "$packages"
    if [ "$assume_yes" -ne 1 ]; then
        [ -t 0 ] || die "confirmation required; re-run with --yes"
        printf 'Install these packages and replace the running server? [y/N] '
        read -r answer
        case "$answer" in
            y|Y|yes|YES) ;;
            *) printf 'Update cancelled.\n'; return 0 ;;
        esac
    fi

    # An update must never block on a debconf or conffile prompt: the operator
    # already confirmed the release, and the env files are generated outside the
    # package. Keep a caller-provided DEBIAN_FRONTEND override.
    if command -v apt-get >/dev/null 2>&1 \
        && apt-get --help 2>&1 | grep -q -- '--allow-downgrades'; then
        DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}" \
        APT_LISTCHANGES_FRONTEND=none \
        apt-get install -y --allow-downgrades \
            -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold "$@" \
            || die "package installation failed"
    else
        command -v dpkg >/dev/null 2>&1 || die "apt-get/dpkg not found"
        DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}" \
        dpkg --force-confdef --force-confold -i "$@" \
            || die "package installation failed"
    fi

    if [ "$restart" -eq 1 ]; then
        require_systemd
        for component in $(list_components all); do
            printf 'Restarting %s (%s)...\n' "$component" "$(component_unit "$component")"
            systemctl restart "$(component_unit "$component")" \
                || die "updated, but systemctl restart $component failed"
        done
    else
        printf 'Packages installed. Apply with: sudo aegisctl restart\n'
    fi
    printf 'Updated %s to %s.\n' "$edition" "$target"
}

cmd_version() {
    printf 'aegisctl %s\n' "$AEGISCTL_VERSION"
    if command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -W -f='${Package} ${Version}\n' aegis kraken 2>/dev/null || true
    fi
}

main() {
    [ "$#" -gt 0 ] || {
        usage
        exit 0
    }

    command="$1"
    shift
    component=all

    case "$command" in
        aegis|kraken|monitoring|all)
            component="$command"
            if [ "$#" -gt 0 ]; then
                command="$1"
                shift
            else
                command=status
            fi
            ;;
    esac

    case "$command" in
        start|stop|restart|status|ps|url|setup-token|credentials)
            if [ "$#" -gt 0 ]; then
                case "$1" in
                    aegis|kraken|monitoring|all)
                        component="$1"
                        shift
                        ;;
                    -h|--help)
                        command_usage "$command"
                        return 0
                        ;;
                    --*)
                        # start parses --wait/--timeout itself; other commands
                        # have no options and must not swallow them silently.
                        [ "$command" = "start" ] \
                            || usage_error "unknown option: $1"
                        ;;
                    *)
                        usage_error "unknown component: $1 (use aegis, kraken, monitoring, or all)"
                        ;;
                esac
            fi
            ;;
        logs)
            case "${1:-}" in
                -h|--help)
                    command_usage logs
                    return 0
                    ;;
                aegis|kraken|monitoring|all)
                    component="$1"
                    shift
                    ;;
                ""|-*)
                    ;;
                *)
                    usage_error "unknown component: $1 (use aegis, kraken, monitoring, or all)"
                    ;;
            esac
            ;;
        configure|config|setup)
            if [ "$component" = "all" ] && [ "$#" -gt 0 ]; then
                case "$1" in
                    -h|--help)
                        command_usage configure
                        return 0
                        ;;
                    aegis|kraken|monitoring|all)
                        component="$1"
                        shift
                        ;;
                esac
            fi
            ;;
        join)
            case "${1:-}" in
                -h|--help)
                    command_usage join
                    return 0
                    ;;
            esac
            ;;
        setup-token)
            case "${1:-}" in
                -h|--help)
                    command_usage setup-token
                    return 0
                    ;;
            esac
            ;;
        update)
            case "${1:-}" in
                -h|--help)
                    command_usage update
                    return 0
                    ;;
            esac
            ;;
    esac

    case "$command" in
        help|-h|--help)
            if [ "$#" -gt 0 ]; then
                command_usage "$1" || exit $?
            else
                usage
            fi
            ;;
        version|--version)
            cmd_version
            ;;
        start)
            cmd_start "$component" "$@"
            ;;
        stop)
            cmd_stop "$component"
            ;;
        restart)
            cmd_restart "$component"
            ;;
        status)
            cmd_status "$component"
            ;;
        ps)
            cmd_ps "$component"
            ;;
        logs)
            cmd_logs "$component" "$@"
            ;;
        doctor)
            cmd_doctor
            ;;
        url)
            cmd_url "$component"
            ;;
        configure|config|setup)
            cmd_configure "$component" "$@"
            ;;
        credentials)
            cmd_credentials "$component"
            ;;
        join)
            cmd_join "$@"
            ;;
        setup-token)
            cmd_setup_token "$component"
            ;;
        update)
            [ "$component" = "all" ] \
                || usage_error "aegisctl update updates the installed packages; do not pass a component"
            cmd_update "$@"
            ;;
        *)
            printf 'aegisctl: unknown command: %s\n\n' "$command" >&2
            usage >&2
            exit 2
            ;;
    esac
}

main "$@"
