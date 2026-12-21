#!/usr/bin/env bash
# Linux package lifecycle test: install 4.3.0, upgrade to 5.0.0, install the
# suite, keep operator config, uninstall and purge the agent.
#
# Run as root in a clean Debian/Ubuntu container with the old and new package
# directories mounted. No network, Docker daemon or real systemd is required:
# dummy ca-certificates/docker.io packages satisfy dpkg dependencies and stubs
# record systemctl calls (the postinst checks /run/systemd/system).
#
# Example:
#   docker run --rm -v "$PWD/dist:/oldpkgs:ro" -v "$PWD/.tmp/limits/pkg5:/newpkgs:ro" \
#     -e OLD_PKGS=/oldpkgs -e NEW_PKGS=/newpkgs debian:bookworm-slim \
#     bash /dev/stdin < scripts/tests/linux_package_lifecycle.sh
set -euo pipefail

OLD_PKGS="${OLD_PKGS:-/oldpkgs}"
NEW_PKGS="${NEW_PKGS:-/newpkgs}"
OLD_VERSION="${OLD_VERSION:-4.3.0}"
NEW_VERSION="${NEW_VERSION:-5.0.0}"
export DEBIAN_FRONTEND=noninteractive

checks=0
failures=0
ok() { checks=$((checks + 1)); printf 'PASS %s\n' "$1"; }
bad() { checks=$((checks + 1)); failures=$((failures + 1)); printf 'FAIL %s\n' "$1"; }
assert_eq() {
    if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', want '$2')"; fi
}
assert_file() {
    if [ -f "$1" ]; then ok "$2"; else bad "$2 (missing $1)"; fi
}
assert_absent() {
    if [ ! -e "$1" ]; then ok "$2"; else bad "$2 (still present $1)"; fi
}
assert_grep() {
    if grep -q -- "$1" "$2" 2>/dev/null; then ok "$3"; else bad "$3 ('$1' not in $2)"; fi
}
assert_not_grep() {
    if grep -q -- "$1" "$2" 2>/dev/null; then bad "$4 ('$1' found in $2)"; else ok "$3"; fi
}
assert_mode() {
    mode="$(stat -c '%a' "$1")"
    assert_eq "$mode" "$2" "$3"
}
assert_root_owned() {
    owner="$(stat -c '%U:%G' "$1")"
    assert_eq "$owner" "root:root" "$2"
}
file_hash() { sha256sum "$1" | awk '{print $1}'; }

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root inside a clean container" >&2
    exit 1
fi
for f in \
    "$OLD_PKGS/aegis_${OLD_VERSION}_amd64.deb" \
    "$OLD_PKGS/kraken_${OLD_VERSION}_amd64.deb" \
    "$OLD_PKGS/aegis-agent_${OLD_VERSION}_amd64.deb" \
    "$NEW_PKGS/aegis_${NEW_VERSION}_amd64.deb" \
    "$NEW_PKGS/kraken_${NEW_VERSION}_amd64.deb" \
    "$NEW_PKGS/aegis-suite_${NEW_VERSION}_all.deb" \
    "$NEW_PKGS/aegis-agent_${NEW_VERSION}_amd64.deb"; do
    if [ ! -f "$f" ]; then
        echo "missing package: $f" >&2
        exit 1
    fi
done

# --- clean-host fixtures: systemd/docker stubs and dependency stubs ---------
mkdir -p /run/systemd/system
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/sh
echo "systemctl $*" >> /tmp/systemctl.log
exit 0
EOF
cat > /usr/local/bin/docker <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 /usr/local/bin/systemctl /usr/local/bin/docker

for dep in ca-certificates docker.io; do
    if ! dpkg -s "$dep" >/dev/null 2>&1; then
        stage="/tmp/dummy-$dep"
        mkdir -p "$stage/DEBIAN"
        cat > "$stage/DEBIAN/control" <<EOF
Package: $dep
Version: 99.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Aegis Test <test@aegis.local>
Description: dummy dependency for the package lifecycle test
EOF
        dpkg-deb --build --root-owner-group "$stage" "/tmp/${dep}_99.0_amd64.deb" >/dev/null
        dpkg -i "/tmp/${dep}_99.0_amd64.deb" >/dev/null
    fi
done

# --- install 4.3.0 -----------------------------------------------------------
: > /tmp/systemctl.log
if ! dpkg -i \
    "$OLD_PKGS/aegis_${OLD_VERSION}_amd64.deb" \
    "$OLD_PKGS/kraken_${OLD_VERSION}_amd64.deb" \
    "$OLD_PKGS/aegis-agent_${OLD_VERSION}_amd64.deb" >/tmp/dpkg-old.log 2>&1; then
    cat /tmp/dpkg-old.log
    bad "install $OLD_VERSION packages"
else
    ok "install $OLD_VERSION packages"
fi
for pkg in aegis kraken aegis-agent; do
    assert_eq "$(dpkg-query -W -f='${Version}' "$pkg")" "$OLD_VERSION" "old version $pkg=$OLD_VERSION"
done
for envf in /etc/aegis/server.env /etc/aegis/kraken.env; do
    assert_file "$envf" "old install created $envf"
    assert_mode "$envf" 600 "old $envf mode 600"
    assert_root_owned "$envf" "old $envf owned by root"
done
assert_eq "$(readlink -f /usr/local/bin/ak)" "/usr/local/lib/aegis/ak-aegis" "ak alternative resolves to aegis copy"
assert_file /etc/systemd/system/aegis.service "aegis.service installed"
assert_file /etc/systemd/system/kraken.service "kraken.service installed"
assert_file /lib/systemd/system/aegis-agent.service "aegis-agent.service installed"
assert_eq "$(readlink /opt/aegis/server/.env)" "/etc/aegis/server.env" "aegis .env symlink"
assert_eq "$(readlink /opt/aegis/kraken/.env)" "/etc/aegis/kraken.env" "kraken .env symlink"
assert_not_grep "aegis-kraken-control" /opt/aegis/kraken/docker-compose.yml \
    "old kraken compose has no activation controller" "old kraken compose unexpectedly has controller"
assert_grep "enable aegis.service" /tmp/systemctl.log "old aegis postinst enables unit"
assert_grep "enable kraken.service" /tmp/systemctl.log "old kraken postinst enables unit"
assert_grep "enable aegis-agent.service" /tmp/systemctl.log "old agent postinst enables unit"

# Operator state that must survive an upgrade.
printf 'OPERATOR_SENTINEL=keep-server\n' >> /etc/aegis/server.env
printf 'OPERATOR_SENTINEL=keep-kraken\n' >> /etc/aegis/kraken.env
mkdir -p /var/lib/aegis/server /var/lib/aegis/kraken /var/lib/aegis-agent
touch /var/lib/aegis/server/images.ok /var/lib/aegis/kraken/images.ok
printf 'keep-agent-state\n' > /var/lib/aegis-agent/operator-sentinel
chmod 0600 /var/lib/aegis-agent/operator-sentinel
server_api_pre="$(sed -n 's/^AEGIS_API_KEY=//p' /etc/aegis/server.env | head -n1)"
kraken_db_pre="$(sed -n 's/^KRAKEN_DB_PASSWORD=//p' /etc/aegis/kraken.env | head -n1)"

# --- upgrade to 5.0.0 --------------------------------------------------------
: > /tmp/systemctl.log
if ! dpkg -i \
    "$NEW_PKGS/aegis_${NEW_VERSION}_amd64.deb" \
    "$NEW_PKGS/kraken_${NEW_VERSION}_amd64.deb" \
    "$NEW_PKGS/aegis-agent_${NEW_VERSION}_amd64.deb" >/tmp/dpkg-new.log 2>&1; then
    cat /tmp/dpkg-new.log
    bad "upgrade to $NEW_VERSION packages"
else
    ok "upgrade to $NEW_VERSION packages"
fi
for pkg in aegis kraken aegis-agent; do
    assert_eq "$(dpkg-query -W -f='${Version}' "$pkg")" "$NEW_VERSION" "new version $pkg=$NEW_VERSION"
done
assert_eq "$(sed -n 's/^AEGIS_API_KEY=//p' /etc/aegis/server.env | head -n1)" "$server_api_pre" "upgrade preserved Aegis API key"
assert_eq "$(sed -n 's/^KRAKEN_DB_PASSWORD=//p' /etc/aegis/kraken.env | head -n1)" "$kraken_db_pre" "upgrade preserved Kraken DB password"
assert_grep "OPERATOR_SENTINEL=keep-server" /etc/aegis/server.env "upgrade preserved server sentinel"
assert_grep "OPERATOR_SENTINEL=keep-kraken" /etc/aegis/kraken.env "upgrade preserved kraken sentinel"
assert_grep "^KRAKEN_INGEST_URL=http://aegis-brain:8000" /etc/aegis/kraken.env "separate packages wired KRAKEN_INGEST_URL on upgrade"
assert_grep "^KRAKEN_SSO_ENABLED=true" /etc/aegis/server.env "separate packages wired SSO on server"
assert_grep "^KRAKEN_SSO_ENABLED=true" /etc/aegis/kraken.env "separate packages wired SSO on kraken"
assert_file /usr/local/lib/aegis/aegis-join.sh "standalone aegis join helper installed"
assert_file /usr/local/lib/aegis/kraken-join.sh "standalone kraken join helper installed"
assert_absent /var/lib/aegis/server/images.ok "upgrade removed server images.ok marker"
assert_absent /var/lib/aegis/kraken/images.ok "upgrade removed kraken images.ok marker"
assert_file /opt/aegis/kraken/services/kraken/activation/main.py "new kraken activation controller payload present"
assert_grep "aegis-kraken-control" /opt/aegis/kraken/docker-compose.yml "new kraken compose has activation controller"
assert_grep "MALLOC_ARENA_MAX" /opt/aegis/kraken/docker-compose.yml "new kraken compose has MALLOC_ARENA_MAX"
assert_grep "KRAKEN_WORKERS" /opt/aegis/kraken/docker-compose.yml "new kraken compose has KRAKEN_WORKERS"
assert_grep "MALLOC_ARENA_MAX" /opt/aegis/server/docker-compose.yml "new server compose has MALLOC_ARENA_MAX"
assert_grep "--hz 2" /opt/aegis/server/docker-compose.yml "new server compose has redis hz tuning"
assert_grep "AEGISCTL_VERSION=\"${NEW_VERSION}\"" /usr/local/lib/aegis/aegisctl-aegis "aegisctl-aegis carries new version"
assert_not_grep "__VERSION__" /usr/local/lib/aegis/aegisctl-aegis "aegisctl-aegis has no template placeholder" "aegisctl-aegis placeholder left"
assert_eq "$(/usr/local/bin/aegis-agent -version)" "$NEW_VERSION" "agent binary reports $NEW_VERSION"
assert_file /var/lib/aegis-agent/operator-sentinel "upgrade preserved agent state"
assert_mode /var/lib/aegis-agent/operator-sentinel 600 "agent state mode preserved"
assert_eq "$(readlink -f /usr/local/bin/aegisctl)" "/usr/local/lib/aegis/aegisctl-aegis" "aegisctl alternative resolves to aegis copy"
if [ -e /usr/local/bin/ak ] || [ -L /usr/local/bin/ak ]; then
    bad "legacy ak alternative removed on upgrade"
else
    ok "legacy ak alternative removed on upgrade"
fi
assert_grep "enable aegis.service" /tmp/systemctl.log "new aegis postinst enables unit"
assert_grep "enable kraken.service" /tmp/systemctl.log "new kraken postinst enables unit"
assert_grep "enable aegis-agent.service" /tmp/systemctl.log "new agent postinst enables unit"
assert_grep "start --no-block aegis.service" /tmp/systemctl.log "new aegis postinst requests start"
assert_grep "start --no-block kraken.service" /tmp/systemctl.log "new kraken postinst requests start"

# --- install the suite metapackage ------------------------------------------
if ! dpkg -i "$NEW_PKGS/aegis-suite_${NEW_VERSION}_all.deb" >/tmp/dpkg-suite.log 2>&1; then
    cat /tmp/dpkg-suite.log
    bad "install aegis-suite $NEW_VERSION"
else
    ok "install aegis-suite $NEW_VERSION"
fi
assert_eq "$(dpkg-query -W -f='${Version}' aegis-suite)" "$NEW_VERSION" "suite version $NEW_VERSION"
assert_grep "OPERATOR_SENTINEL=keep-server" /etc/aegis/server.env "suite install preserved server sentinel"
assert_grep "OPERATOR_SENTINEL=keep-kraken" /etc/aegis/kraken.env "suite install preserved kraken sentinel"
assert_mode /etc/aegis/server.env 600 "suite server.env mode 600"
assert_mode /etc/aegis/kraken.env 600 "suite kraken.env mode 600"
assert_grep "^KRAKEN_INGEST_URL=http://aegis-brain:8000" /etc/aegis/kraken.env "suite wired KRAKEN_INGEST_URL"
assert_grep "^KRAKEN_SSO_ENABLED=true" /etc/aegis/server.env "suite wired SSO on server"
assert_grep "^KRAKEN_SSO_ENABLED=true" /etc/aegis/kraken.env "suite wired SSO on kraken"
assert_file /opt/aegis/monitoring/docker-compose.yml "suite monitoring compose installed"
assert_file /opt/aegis/monitoring/dashboards/aegis-overview.json "suite monitoring Aegis dashboard installed"
assert_file /opt/aegis/monitoring/dashboards/kraken-overview.json "suite monitoring Kraken dashboard installed"
assert_file /etc/systemd/system/aegis-monitoring.service "suite monitoring unit installed"
assert_file /etc/aegis/monitoring.env "suite monitoring env created"
assert_mode /etc/aegis/monitoring.env 600 "suite monitoring env mode 600"
assert_grep "GRAFANA_ADMIN_PASSWORD=" /etc/aegis/monitoring.env "suite monitoring env has Grafana password"
assert_grep "^MONITORING_BIND_ADDRESS=127.0.0.1$" /etc/aegis/monitoring.env "suite monitoring env has bind address"
assert_grep "^GRAFANA_ROOT_URL=http://localhost:3001$" /etc/aegis/monitoring.env "suite monitoring env has Grafana root URL"
assert_grep "enable aegis-monitoring.service" /tmp/systemctl.log "suite postinst enables monitoring unit"
mon_show="$(/usr/local/lib/aegis/aegisctl-aegis configure monitoring 2>&1 || true)"
case "$mon_show" in
    *"Monitoring bind address: 127.0.0.1"*) ok "installed aegisctl configure monitoring read-only" ;;
    *) bad "installed aegisctl configure monitoring read-only" ;;
esac
srv_sso="$(sed -n 's/^KRAKEN_SSO_SECRET=//p' /etc/aegis/server.env | head -n1)"
krk_sso="$(sed -n 's/^KRAKEN_SSO_SECRET=//p' /etc/aegis/kraken.env | head -n1)"
assert_eq "$krk_sso" "$srv_sso" "suite shared SSO secret matches"
assert_eq "$(sed -n 's/^KRAKEN_INGEST_SECRET=//p' /etc/aegis/kraken.env | head -n1)" \
    "$(sed -n 's/^KRAKEN_INGEST_SECRET=//p' /etc/aegis/server.env | head -n1)" "suite shared ingest secret matches"
assert_eq "$(sed -n 's/^KRAKEN_INGEST_KEY=//p' /etc/aegis/kraken.env | head -n1)" \
    "$(sed -n 's/^AEGIS_API_KEY=//p' /etc/aegis/server.env | head -n1)" "suite wired ingest key from server API key"
srv_wired="$(file_hash /etc/aegis/server.env)"
krk_wired="$(file_hash /etc/aegis/kraken.env)"
/usr/local/lib/aegis/suite-wire.sh
assert_eq "$(file_hash /etc/aegis/server.env)" "$srv_wired" "suite-wire is idempotent (server)"
assert_eq "$(file_hash /etc/aegis/kraken.env)" "$krk_wired" "suite-wire is idempotent (kraken)"

# --- uninstall server packages, keep operator config ------------------------
if ! dpkg -r aegis-suite >/tmp/dpkg-rm-suite.log 2>&1; then
    cat /tmp/dpkg-rm-suite.log
    bad "remove aegis-suite"
else
    ok "remove aegis-suite"
fi
suite_status="$(dpkg-query -W -f='${Status}' aegis-suite 2>/dev/null || true)"
case "$suite_status" in
    ""|"deinstall ok config-files"|"unknown ok not-installed") ok "suite no longer installed" ;;
    *) bad "suite no longer installed (got '$suite_status')" ;;
esac
if ! dpkg -r aegis kraken >/tmp/dpkg-rm.log 2>&1; then
    cat /tmp/dpkg-rm.log
    bad "remove aegis and kraken"
else
    ok "remove aegis and kraken"
fi
for pkg in aegis kraken; do
    assert_eq "$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)" "deinstall ok config-files" "$pkg removed (config files kept)"
done
assert_eq "$(file_hash /etc/aegis/server.env)" "$srv_wired" "server.env kept byte-identical after remove"
assert_eq "$(file_hash /etc/aegis/kraken.env)" "$krk_wired" "kraken.env kept byte-identical after remove"
assert_file /etc/aegis/server.env "server.env exists after uninstall"
assert_file /etc/aegis/kraken.env "kraken.env exists after uninstall"
assert_absent /usr/local/lib/aegis/aegisctl-aegis "aegisctl-aegis payload removed"
assert_absent /opt/aegis/kraken/services/kraken/activation/main.py "kraken payload removed"
if [ -L /usr/local/bin/aegisctl ] || [ -e /usr/local/bin/aegisctl ]; then
    bad "aegisctl alternative removed with both packages"
else
    ok "aegisctl alternative removed with both packages"
fi

# --- agent remove/purge -----------------------------------------------------
if ! dpkg -r aegis-agent >/tmp/dpkg-rm-agent.log 2>&1; then
    cat /tmp/dpkg-rm-agent.log
    bad "remove aegis-agent"
else
    ok "remove aegis-agent"
fi
assert_absent /usr/local/bin/aegis-agent "agent binary removed"
assert_absent /lib/systemd/system/aegis-agent.service "agent unit removed"
assert_file /var/lib/aegis-agent/operator-sentinel "agent state kept on remove"
if ! dpkg -P aegis-agent >/tmp/dpkg-purge-agent.log 2>&1; then
    cat /tmp/dpkg-purge-agent.log
    bad "purge aegis-agent"
else
    ok "purge aegis-agent"
fi
assert_absent /var/lib/aegis-agent "agent state removed on purge"
assert_file /etc/aegis/server.env "server.env survives agent purge"
assert_file /etc/aegis/kraken.env "kraken.env survives agent purge"

printf '\nLIFECYCLE SUMMARY: %d checks, %d failed\n' "$checks" "$failures"
if [ "$failures" -ne 0 ]; then
    exit 1
fi
