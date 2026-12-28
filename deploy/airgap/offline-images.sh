#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Seal, verify and load the OCI images used by a local Compose project.
# This is the air-gapped Compose deployment helper: it does not pull from a
# registry and refuses to save an image that is not already present locally.
#
# Usage:
#   deploy/airgap/offline-images.sh save ARCHIVE [options]
#   deploy/airgap/offline-images.sh verify ARCHIVE
#   deploy/airgap/offline-images.sh load ARCHIVE
#
# Options for save:
#   --project NAME          Compose project name (default: aegis)
#   --compose-file FILE     Compose file (default: <repo>/docker-compose.yml)
#   --env-file FILE         Env file passed to docker compose (default: <repo>/.env if present)
#   --service NAME          Add a service (repeatable; default Aegis core services)
#   --with-kraken           Add the Kraken Compose services (enables the kraken profile)
#   --with-monitoring       Add the Aegis Suite Prometheus/Grafana/Alertmanager images
#   --profile NAME          Add a Compose profile (repeatable)
#   --force                 Replace an existing archive
#
# The archive is gzip-compressed and has two sidecars next to it:
#   ARCHIVE.sha256          SHA-256 of the archive (checked by verify/load)
#   ARCHIVE.images.txt      image ID and reference of every saved image
#
# A verified, loaded archive has no network dependency. Use it with
# `docker compose ... up -d --no-build --pull never` so Compose never contacts
# a registry.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

CORE_SERVICES=(
  aegis-postgres aegis-redis aegis-brain aegis-dnsmasq aegis-frontend aegis-caddy
)
KRAKEN_SERVICES=(
  aegis-kraken-db aegis-kraken-redis aegis-kraken-init aegis-kraken-control
  aegis-kraken-broker aegis-kraken aegis-kraken-rdp aegis-kraken-sensors
  aegis-kraken-sandbox-image
)

die() { printf '[X] %s\n' "$*" >&2; exit 1; }
note() { printf '[i] %s\n' "$*"; }

usage() {
  sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "sha256sum or shasum is required"
  fi
}

verify_archive() {
  local archive="$1" sidecar expected actual
  [ -f "$archive" ] || die "archive not found: $archive"
  sidecar="${archive}.sha256"
  [ -f "$sidecar" ] || die "checksum sidecar not found: $sidecar"
  expected="$(awk 'NR==1 {print $1}' "$sidecar")"
  [ -n "$expected" ] || die "empty checksum sidecar: $sidecar"
  actual="$(sha256_file "$archive")"
  [ "$actual" = "$expected" ] || die "SHA-256 mismatch for $archive (expected $expected, got $actual)"
  note "checksum ok: $(basename "$archive")"
}

cmd_save() {
  local archive="" project="aegis" compose_file="$ROOT/docker-compose.yml"
  local env_file="" force=0 with_kraken=0 with_monitoring=0
  local -a services=() profiles=()
  if [ $# -lt 1 ]; then die "save requires an archive path"; fi
  archive="$1"; shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --project) [ $# -ge 2 ] || die "--project needs a value"; project="$2"; shift 2 ;;
      --compose-file) [ $# -ge 2 ] || die "--compose-file needs a value"; compose_file="$2"; shift 2 ;;
      --env-file) [ $# -ge 2 ] || die "--env-file needs a value"; env_file="$2"; shift 2 ;;
      --service) [ $# -ge 2 ] || die "--service needs a value"; services+=("$2"); shift 2 ;;
      --with-kraken) with_kraken=1; shift ;;
      --with-monitoring) with_monitoring=1; shift ;;
      --profile) [ $# -ge 2 ] || die "--profile needs a value"; profiles+=("$2"); shift 2 ;;
      --force) force=1; shift ;;
      *) die "unknown save option: $1" ;;
    esac
  done
  [ -n "$env_file" ] || { [ -f "$ROOT/.env" ] && env_file="$ROOT/.env" || true; }
  [ ${#services[@]} -gt 0 ] || services=("${CORE_SERVICES[@]}")
  if [ "$with_kraken" = "1" ]; then
    services+=("${KRAKEN_SERVICES[@]}")
    local has_kraken_profile=0 existing_profile
    for existing_profile in "${profiles[@]:-}"; do
      [ "$existing_profile" = "kraken" ] && has_kraken_profile=1
    done
    [ "$has_kraken_profile" = "1" ] || profiles+=("kraken")
  fi

  if [ -e "$archive" ] && [ "$force" != "1" ]; then
    die "archive exists: $archive (use --force to replace it)"
  fi

  local -a compose_args=(-p "$project" -f "$compose_file")
  local profile_name
  for profile_name in "${profiles[@]:-}"; do
    [ -n "$profile_name" ] && compose_args+=(--profile "$profile_name")
  done
  if [ -n "$env_file" ]; then compose_args+=(--env-file "$env_file"); fi
  local config_out
  config_out="$(cd "$ROOT" && docker compose "${compose_args[@]}" config --images "${services[@]}")"
  if [ "$with_monitoring" = "1" ]; then
    local monitoring_out
    monitoring_out="$(cd "$ROOT" && GRAFANA_ADMIN_PASSWORD=offline-config \
      docker compose -p aegis-monitoring -f "$ROOT/packaging/server/monitoring/docker-compose.yml" config --images)"
    config_out="${config_out}
${monitoring_out}"
  fi
  local -a images=()
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    local duplicate=0 existing
    for existing in "${images[@]:-}"; do
      if [ "$existing" = "$line" ]; then duplicate=1; break; fi
    done
    if [ "$duplicate" = "0" ]; then images+=("$line"); fi
  done <<< "$config_out"
  [ ${#images[@]} -gt 0 ] || die "no images resolved for services: ${services[*]}"

  for line in "${images[@]}"; do
    docker image inspect "$line" >/dev/null 2>&1 \
      || die "image not present locally: $line (build or pull it before sealing)"
  done

  mkdir -p "$(dirname "$archive")"
  local tmp="${archive}.tmp.$$"
  trap 'rm -f "$tmp"' RETURN
  note "saving ${#images[@]} image(s) to $archive"
  docker save "${images[@]}" | gzip -9 > "$tmp"
  mv "$tmp" "$archive"
  trap - RETURN

  local digest
  digest="$(sha256_file "$archive")"
  printf '%s  %s\n' "$digest" "$(basename "$archive")" > "${archive}.sha256"
  : > "${archive}.images.txt"
  for line in "${images[@]}"; do
    local image_id
    image_id="$(docker image inspect --format '{{.Id}}' "$line")"
    printf '%s %s\n' "$image_id" "$line" >> "${archive}.images.txt"
  done
  note "saved $(basename "$archive") ($(wc -c < "$archive") bytes, sha256 ${digest})"
}

cmd_load() {
  local archive="${1:-}"
  [ -n "$archive" ] || die "load requires an archive path"
  verify_archive "$archive"
  gzip -dc "$archive" | docker load >/dev/null
  local count=0 ref
  if [ -f "${archive}.images.txt" ]; then
    while read -r _image_id ref; do
      [ -n "${ref:-}" ] || continue
      docker image inspect "$ref" >/dev/null 2>&1 \
        || die "image missing after load: $ref"
      count=$((count + 1))
    done < "${archive}.images.txt"
  fi
  note "loaded $(basename "$archive") (${count} declared image references verified)"
}

case "${1:-}" in
  save) shift; cmd_save "$@" ;;
  verify)
    shift
    [ $# -eq 1 ] || die "verify requires exactly one archive path"
    verify_archive "$1"
    ;;
  load) shift; cmd_load "$@" ;;
  -h|--help|help|"") usage ;;
  *) die "unknown command: $1 (use save, verify, load or --help)" ;;
esac
