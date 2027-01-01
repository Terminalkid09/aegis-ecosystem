#!/bin/sh
# Functional smoke test for the packaged aegisctl CLI without Docker or systemd.
# Run on Linux/WSL: sh scripts/tests/aegisctl_smoke.sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
AEGISCTL="$ROOT/packaging/server/aegisctl.sh"
HELPER="$ROOT/packaging/server/aegis/ui-port.sh"
TMP="$(mktemp -d)"
trap 'kill "${HOLDER_PID:-}" 2>/dev/null || true; rm -rf "$TMP"' EXIT

BIN="$TMP/bin"
mkdir -p "$BIN" "$TMP/server" "$TMP/kraken"
cat > "$BIN/id" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-u" ]; then
    echo 0
else
    exec /usr/bin/id "$@"
fi
EOF
cat > "$BIN/systemctl" <<'EOF'
#!/bin/sh
case "$*" in
    "is-active --quiet "*) exit 3 ;;
    "is-active "*) echo inactive; exit 3 ;;
    "is-enabled --quiet "*) exit 0 ;;
    "is-enabled "*) echo enabled; exit 0 ;;
    start*|stop*|restart*) printf '%s\n' "$*" >> "$AEGISCTL_SMOKE_SYSTEMCTL"; exit 0 ;;
    *) exit 0 ;;
esac
EOF
cat > "$BIN/docker" <<'EOF'
#!/bin/sh
case "$*" in
    "compose version") echo "Docker Compose version v2.29.0" ;;
    "info --format "*) echo "27.0" ;;
    ps*) : ;;
    compose*) echo "fake compose: $*" ;;
    *) echo "fake docker: $*" ;;
esac
EOF
cat > "$BIN/dpkg-query" <<'EOF'
#!/bin/sh
echo 5.0.0
EOF
chmod 0755 "$BIN/id" "$BIN/systemctl" "$BIN/docker" "$BIN/dpkg-query"

ENV_FILE="$TMP/server.env"
cat > "$ENV_FILE" <<'EOF'
AEGIS_DOMAIN=aegis.local
ACME_EMAIL=internal
AEGIS_UI_PORT=3000
PUBLIC_BASE_URL=https://aegis.local
ALLOWED_ORIGINS=https://aegis.local,http://localhost:3000
AEGIS_API_KEY=api-key-smoke-123
AGENT_ENROLL_KEY=enroll-key-smoke-456
POSTGRES_PASSWORD=db-password-must-not-print
JWT_SECRET=jwt-secret-must-not-print
EOF
chmod 0600 "$ENV_FILE"
KRAKEN_ENV_FILE="$TMP/kraken.env"
cat > "$KRAKEN_ENV_FILE" <<'EOF'
KRAKEN_PORT_EXTERNAL=8001
KRAKEN_PUBLIC_BASE_PATH=
KEEP_KRAKEN=keep-kraken-sentinel
EOF
chmod 0600 "$KRAKEN_ENV_FILE"
mkdir -p "$TMP/monitoring"
MONITORING_ENV_FILE="$TMP/monitoring.env"
cat > "$MONITORING_ENV_FILE" <<'EOF'
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=initial-monitoring-password-123
PROM_PORT_EXTERNAL=9090
GRAFANA_PORT_EXTERNAL=3001
ALERTMANAGER_PORT_EXTERNAL=9093
PROM_RETENTION_DAYS=14d
GRAFANA_ROOT_URL=http://localhost:3001
KEEP_MONITORING=monitoring-sentinel
EOF
chmod 0600 "$MONITORING_ENV_FILE"
export PATH="$BIN:$PATH"
export AEGISCTL_SERVER_DIR="$TMP/server"
export AEGISCTL_KRAKEN_DIR="$TMP/kraken"
export AEGISCTL_MONITORING_DIR="$TMP/monitoring"
export AEGISCTL_SERVER_ENV="$ENV_FILE"
export AEGISCTL_KRAKEN_ENV="$KRAKEN_ENV_FILE"
export AEGISCTL_MONITORING_ENV="$MONITORING_ENV_FILE"
export AEGISCTL_UI_HELPER="$HELPER"
export AEGISCTL_SMOKE_SYSTEMCTL="$TMP/systemctl.log"
export AEGISCTL_SMOKE_JOIN_LOG="$TMP/join.log"
cat > "$TMP/join-helper.sh" <<'EOF'
#!/bin/sh
echo "join-helper ran" >> "$AEGISCTL_SMOKE_JOIN_LOG"
EOF
chmod 0755 "$TMP/join-helper.sh"
export AEGISCTL_WIRE_SCRIPT="$TMP/join-helper.sh"

# A real listener on 3000 exercises the start-time fallback. If the port is
# already occupied, the same path is exercised without starting our holder.
python3 -c 'import socket,time; s=socket.socket(); s.bind(("127.0.0.1",3000)); s.listen(); time.sleep(20)' \
    >/dev/null 2>&1 &
HOLDER_PID=$!
sleep 0.3

sh "$AEGISCTL" --help > "$TMP/help.out"
grep -q "aegisctl - manage the installed Aegis and Kraken server stacks" "$TMP/help.out"
grep -q "aegisctl help \[command\]" "$TMP/help.out"
sh "$AEGISCTL" help logs > "$TMP/help-logs.out"
grep -q "Usage: aegisctl logs" "$TMP/help-logs.out"
sh "$AEGISCTL" help update > "$TMP/help-update.out"
grep -q "Usage: aegisctl update" "$TMP/help-update.out"
sh "$AEGISCTL" help configure > "$TMP/help-configure.out"
grep -q "Usage:" "$TMP/help-configure.out"
grep -q "configure monitoring" "$TMP/help-configure.out"
grep -q "configure kraken" "$TMP/help-configure.out"
sh "$AEGISCTL" help credentials > "$TMP/help-credentials.out"
grep -q "Usage: sudo aegisctl credentials" "$TMP/help-credentials.out"
sh "$AEGISCTL" configure monitoring --help > "$TMP/help-configure-monitoring.out"
grep -q -- "--bind-address" "$TMP/help-configure-monitoring.out"
sh "$AEGISCTL" kraken configure --help > "$TMP/help-configure-kraken.out"
grep -q -- "--cape-url" "$TMP/help-configure-kraken.out"
if sh "$AEGISCTL" logs --bogus > "$TMP/bad-option.out" 2>&1; then
    echo "invalid logs option unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
sh "$AEGISCTL" logs --help > "$TMP/help-logs-option.out"
grep -q "Usage: aegisctl logs" "$TMP/help-logs-option.out"

sh "$AEGISCTL" status > "$TMP/status.out"
grep -q "aegis" "$TMP/status.out"
grep -q "kraken" "$TMP/status.out"
if sh "$AEGISCTL" status does-not-exist > "$TMP/unknown.out" 2>&1; then
    echo "unknown component unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
grep -q "unknown component" "$TMP/unknown.out"

sh "$AEGISCTL" url > "$TMP/url-before.out"
grep -q "https://aegis.local/" "$TMP/url-before.out"
grep -q "Monitoring: Grafana http://localhost:3001/" "$TMP/url-before.out"
grep -q "published on 127.0.0.1:3001" "$TMP/url-before.out"

sh "$AEGISCTL" start aegis > "$TMP/start.out"
grep -q "switched to" "$TMP/start.out"

# --wait blocks on the unit and then polls Compose; the fake docker answers with
# a running, healthy container so the loop must terminate before the timeout.
sh "$AEGISCTL" start aegis --wait --timeout 5 > "$TMP/start-wait.out"
grep -q "Ready aegis" "$TMP/start-wait.out"
if sh "$AEGISCTL" start aegis --timeout nope > "$TMP/start-bad-timeout.out" 2>&1; then
    echo "non-numeric start timeout unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
if sh "$AEGISCTL" start aegis --bogus > "$TMP/start-bad-option.out" 2>&1; then
    echo "unknown start option unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
sh "$AEGISCTL" url aegis > "$TMP/url-after.out"
grep -q "localhost:3001" "$TMP/url-after.out"

# The boot helper must also switch a stale 3000 when no Aegis frontend owns it.
sed -i 's/^AEGIS_UI_PORT=.*/AEGIS_UI_PORT=3000/' "$ENV_FILE"
sh "$ROOT/packaging/server/aegis/ensure-ui-port.sh" > "$TMP/ensure.out" 2>&1
grep -q "switched to 3001" "$TMP/ensure.out"

sh "$AEGISCTL" ps aegis > "$TMP/ps.out"
grep -q "fake compose" "$TMP/ps.out"
sh "$AEGISCTL" logs aegis --tail 5 > "$TMP/logs.out"
grep -q "fake compose" "$TMP/logs.out"

sh "$AEGISCTL" configure --domain soc.example.com --email ops@example.com > "$TMP/configure.out"
sh "$AEGISCTL" url aegis > "$TMP/url-configured.out"
grep -q "https://soc.example.com/" "$TMP/url-configured.out"
if sh "$AEGISCTL" configure --domain 'bad..host' --email ops@example.com > "$TMP/bad-domain.out" 2>&1; then
    echo "invalid domain unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
if sh "$AEGISCTL" configure --domain public.example.com --email internal > "$TMP/bad-email.out" 2>&1; then
    echo "public domain without ACME email unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
if sh "$AEGISCTL" configure --domain soc.example.com --email ops@example.com --public-url https://other.example.com > "$TMP/bad-public.out" 2>&1; then
    echo "inconsistent public URL unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
if sh "$AEGISCTL" update --version 5.0 --check > "$TMP/bad-version.out" 2>&1; then
    echo "invalid update version unexpectedly succeeded" >&2
    exit 1
else
    [ "$?" -eq 2 ]
fi
sh "$AEGISCTL" update --version 5.0.0 --check > "$TMP/update-check.out"
grep -q "Installed: both 5.0.0" "$TMP/update-check.out"
grep -q "AEGIS_DOMAIN=soc.example.com" "$ENV_FILE"
grep -q "ALLOWED_ORIGINS=.*http://localhost:3001" "$ENV_FILE"

sh "$AEGISCTL" join > "$TMP/join.out"
grep -q "Joined Aegis and Kraken" "$TMP/join.out"
grep -q "join-helper ran" "$AEGISCTL_SMOKE_JOIN_LOG"
sh "$AEGISCTL" help join > "$TMP/help-join.out"
grep -q "Usage: sudo aegisctl join" "$TMP/help-join.out"
sh "$AEGISCTL" help setup-token > "$TMP/help-setup-token.out"
grep -q "Usage: sudo aegisctl setup-token" "$TMP/help-setup-token.out"

# --- monitoring configuration and credentials ---
sh "$AEGISCTL" configure monitoring > "$TMP/monitor-show.out"
grep -q "Monitoring bind address: 127.0.0.1" "$TMP/monitor-show.out"
grep -q "Grafana URL:  http://localhost:3001/" "$TMP/monitor-show.out"

sh "$AEGISCTL" configure monitoring --grafana-port 3101 > "$TMP/monitor-port.out"
grep -q "Configured monitoring: bind 127.0.0.1, Grafana http://localhost:3101/" "$TMP/monitor-port.out"
grep -q "^GRAFANA_ROOT_URL=http://localhost:3101$" "$MONITORING_ENV_FILE"

printf 'vpn-grafana-password-2026\n' > "$TMP/grafana-pass.txt"
chmod 0600 "$TMP/grafana-pass.txt"
sh "$AEGISCTL" configure monitoring \
    --bind-address 10.8.0.5 \
    --grafana-port 3102 \
    --prometheus-port 9190 \
    --alertmanager-port 9193 \
    --grafana-url "https://monitoring.example.com/" \
    --retention 30d \
    --grafana-password-file "$TMP/grafana-pass.txt" \
    > "$TMP/monitor-remote.out" 2>&1
grep -q "Configured monitoring: bind 10.8.0.5" "$TMP/monitor-remote.out"
grep -q "Warning: monitoring ports are published on 10.8.0.5" "$TMP/monitor-remote.out"
grep -q "^MONITORING_BIND_ADDRESS=10.8.0.5$" "$MONITORING_ENV_FILE"
grep -q "^GRAFANA_PORT_EXTERNAL=3102$" "$MONITORING_ENV_FILE"
grep -q "^PROM_PORT_EXTERNAL=9190$" "$MONITORING_ENV_FILE"
grep -q "^ALERTMANAGER_PORT_EXTERNAL=9193$" "$MONITORING_ENV_FILE"
grep -q "^GRAFANA_ROOT_URL=https://monitoring.example.com$" "$MONITORING_ENV_FILE"
grep -q "^PROM_RETENTION_DAYS=30d$" "$MONITORING_ENV_FILE"
grep -q "^GRAFANA_ADMIN_PASSWORD=vpn-grafana-password-2026$" "$MONITORING_ENV_FILE"
grep -q "^KEEP_MONITORING=monitoring-sentinel$" "$MONITORING_ENV_FILE"
[ "$(stat -c %a "$MONITORING_ENV_FILE")" = "600" ]

sh "$AEGISCTL" url monitoring > "$TMP/url-monitor.out"
grep -q "Grafana https://monitoring.example.com/" "$TMP/url-monitor.out"
grep -q "published on 10.8.0.5:3102" "$TMP/url-monitor.out"
grep -q "http://10.8.0.5:9190/" "$TMP/url-monitor.out"

sh "$AEGISCTL" monitoring configure > "$TMP/monitor-readonly.out"
grep -q "Monitoring bind address: 10.8.0.5" "$TMP/monitor-readonly.out"
grep -q "Grafana URL:  https://monitoring.example.com/" "$TMP/monitor-readonly.out"

for bad in \
    "configure monitoring --bind-address not-an-ip" \
    "configure monitoring --grafana-port 70000" \
    "configure monitoring --grafana-port 9190" \
    "configure monitoring --grafana-url ftp://bad" \
    "configure monitoring --retention 0d" \
    "configure monitoring --retention 12x"; do
    # shellcheck disable=SC2086
    if sh "$AEGISCTL" $bad > "$TMP/monitor-bad.out" 2>&1; then
        echo "invalid monitoring config unexpectedly succeeded: $bad" >&2
        exit 1
    fi
done
printf 'short\n' > "$TMP/short-pass.txt"
if sh "$AEGISCTL" configure monitoring --grafana-password-file "$TMP/short-pass.txt" > "$TMP/monitor-badpass.out" 2>&1; then
    echo "short Grafana password unexpectedly accepted" >&2
    exit 1
fi

# --- Kraken detonation / CAPEv2 configuration ---
printf 'cape+token&with|special=chars\n' > "$TMP/cape.token"
printf 'second-cape+token\n' > "$TMP/cape2.token"
printf 'http+detonation&token\n' > "$TMP/det.token"
chmod 0600 "$TMP/cape.token" "$TMP/cape2.token" "$TMP/det.token"
sh "$AEGISCTL" configure kraken \
    --port 8101 \
    --public-base-path /deception/ \
    --ingest-url http://brain.example:8000/ \
    > "$TMP/kraken-basic.out"
grep -q "Configured Kraken: port 8101, base path /deception, ingest http://brain.example:8000" "$TMP/kraken-basic.out"
grep -q "^KRAKEN_PORT_EXTERNAL=8101$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_PUBLIC_BASE_PATH=/deception$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_INGEST_URL=http://brain.example:8000$" "$KRAKEN_ENV_FILE"
grep -q "^KEEP_KRAKEN=keep-kraken-sentinel$" "$KRAKEN_ENV_FILE"

sh "$AEGISCTL" configure kraken --native > "$TMP/kraken-native.out"
grep -q "Detonation: Kraken native (QEMU/KVM)" "$TMP/kraken-native.out"
grep -q "^KRAKEN_DETONATION_ENABLED=true$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_DETONATION_PROVIDER=native$" "$KRAKEN_ENV_FILE"
sh "$AEGISCTL" configure kraken > "$TMP/kraken-native-show.out"
grep -q "Detonation: Kraken native (QEMU/KVM)" "$TMP/kraken-native-show.out"

sh "$AEGISCTL" configure kraken \
    --cape-url https://cape.lab.example/ \
    --cape-token-file "$TMP/cape.token" \
    --cape-machine win10-analysis \
    --cape-poll-interval 7 \
    --detonation-timeout 180 \
    > "$TMP/kraken-cape.out"
grep -q "Configured Kraken: port 8101" "$TMP/kraken-cape.out"
grep -q "Detonation: CAPEv2 https://cape.lab.example (token set)" "$TMP/kraken-cape.out"
! grep -q "cape+token" "$TMP/kraken-cape.out"
grep -q "^KRAKEN_DETONATION_ENABLED=true$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_DETONATION_PROVIDER=cape$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_CAPE_URL=https://cape.lab.example$" "$KRAKEN_ENV_FILE"
grep -qF 'KRAKEN_CAPE_API_TOKEN=cape+token&with|special=chars' "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_CAPE_MACHINE=win10-analysis$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_CAPE_POLL_INTERVAL_S=7$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_DETONATION_TIMEOUT_S=180$" "$KRAKEN_ENV_FILE"
[ "$(stat -c %a "$KRAKEN_ENV_FILE")" = "600" ]

sh "$AEGISCTL" configure kraken > "$TMP/kraken-show.out"
grep -q "Detonation: CAPEv2 (https://cape.lab.example) machine win10-analysis" "$TMP/kraken-show.out"
! grep -q "cape+token" "$TMP/kraken-show.out"

sh "$AEGISCTL" kraken configure --cape-token-file "$TMP/cape2.token" > "$TMP/kraken-rotate.out"
grep -qF 'KRAKEN_CAPE_API_TOKEN=second-cape+token' "$KRAKEN_ENV_FILE"
sh "$AEGISCTL" configure kraken --cape-url https://cape2.lab.example > "$TMP/kraken-url-change.out" 2>&1
grep -q "cleared the old CAPE token" "$TMP/kraken-url-change.out"
grep -q "^KRAKEN_CAPE_URL=https://cape2.lab.example$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_CAPE_API_TOKEN=$" "$KRAKEN_ENV_FILE"

sh "$AEGISCTL" configure kraken \
    --detonation-url https://detonate.lab.example/ \
    --detonation-token-file "$TMP/det.token" \
    > "$TMP/kraken-http.out"
grep -q "Detonation: HTTP https://detonate.lab.example (token set)" "$TMP/kraken-http.out"
grep -q "^KRAKEN_DETONATION_PROVIDER=http$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_DETONATION_URL=https://detonate.lab.example$" "$KRAKEN_ENV_FILE"
grep -qF 'KRAKEN_DETONATION_TOKEN=http+detonation&token' "$KRAKEN_ENV_FILE"

sh "$AEGISCTL" configure kraken --disable-detonation > "$TMP/kraken-disable.out"
grep -q "Detonation: disabled" "$TMP/kraken-disable.out"
grep -q "^KRAKEN_DETONATION_ENABLED=false$" "$KRAKEN_ENV_FILE"
grep -q "^KRAKEN_DETONATION_PROVIDER=native$" "$KRAKEN_ENV_FILE"

for bad in \
    "configure kraken --port 0" \
    "configure kraken --ingest-url brain.example" \
    "configure kraken --public-base-path bad" \
    "configure kraken --cape-url https://cape.lab --detonation-url https://det.lab" \
    "configure kraken --native --cape-url https://cape.lab" \
    "configure kraken --disable-cape --cape-url https://cape.lab" \
    "configure kraken --cape-poll-interval 0" \
    "configure kraken --detonation-timeout 2" \
    "configure kraken --detonation-url ftp://bad"; do
    # shellcheck disable=SC2086
    if sh "$AEGISCTL" $bad > "$TMP/kraken-bad.out" 2>&1; then
        echo "invalid Kraken config unexpectedly succeeded: $bad" >&2
        exit 1
    fi
done
sh "$AEGISCTL" configure kraken --public-base-path "" > "$TMP/kraken-root.out"
grep -q "^KRAKEN_PUBLIC_BASE_PATH=$" "$KRAKEN_ENV_FILE"

# --- credentials (root operator view; secrets printed on purpose) ---
sh "$AEGISCTL" credentials > "$TMP/credentials.out"
grep -q "Aegis API key: api-key-smoke-123" "$TMP/credentials.out"
grep -q "Aegis agent enrollment key: enroll-key-smoke-456" "$TMP/credentials.out"
grep -q "Grafana admin password: vpn-grafana-password-2026" "$TMP/credentials.out"
grep -q "Monitoring Grafana: https://monitoring.example.com/" "$TMP/credentials.out"
grep -q "Prometheus: http://10.8.0.5:9190/" "$TMP/credentials.out"
grep -q "Kraken UI/API: http://127.0.0.1:8101/" "$TMP/credentials.out"
! grep -q "db-password-must-not-print" "$TMP/credentials.out"
! grep -q "jwt-secret-must-not-print" "$TMP/credentials.out"
! grep -q "cape+token" "$TMP/credentials.out"
sh "$AEGISCTL" monitoring credentials > "$TMP/credentials-monitor.out"
grep -q "Grafana admin user: admin" "$TMP/credentials-monitor.out"

sh "$AEGISCTL" stop aegis > "$TMP/stop.out"
grep -q "stop aegis.service" "$AEGISCTL_SMOKE_SYSTEMCTL"

sh "$AEGISCTL" doctor > "$TMP/doctor.out"
grep -q "OK    systemd" "$TMP/doctor.out"
grep -q "OK    aegis env" "$TMP/doctor.out"
grep -q "Resources:" "$TMP/doctor.out"
grep -q "host memory" "$TMP/doctor.out"

printf 'aegisctl smoke PASS\n'
