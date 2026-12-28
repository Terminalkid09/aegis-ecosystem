#!/bin/bash
# Kraken local CI gate (K8). Mirrors the job list proposed for the shared CI
# workflow (see docs/KRAKEN_CI_RELEASE.md) without touching shared CI files.
# Run from services/kraken:
#   PYTHON_BIN=/path/to/python bash scripts/ci_check.sh
# Set SKIP_PIP_AUDIT=1 to run every gate except the dependency audit.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PYTHON_BIN="${PYTHON_BIN:-python}"
SKIP_PIP_AUDIT="${SKIP_PIP_AUDIT:-0}"
RESULTS=()

run_step() {
    local name="$1"
    shift
    echo "=== [Kraken CI] $name ==="
    if "$@"; then
        RESULTS+=("PASS  $name")
    else
        local status=$?
        RESULTS+=("FAIL  $name (exit $status)")
        echo "=== [Kraken CI] $name FAILED (exit $status) ===" >&2
        printf '%s\n' "${RESULTS[@]}"
        exit "$status"
    fi
}

run_step "python-compileall" "$PYTHON_BIN" -m compileall -q app honeypot scripts activation
run_step "js-syntax" bash -c 'for f in app/static/js/*.js scripts/*.cjs; do node --check "$f" || exit 1; done'
run_step "secret-scan" "$PYTHON_BIN" scripts/secret_scan.py
run_step "ruff-lint" "$PYTHON_BIN" -m ruff check app tests
run_step "unit-tests" "$PYTHON_BIN" -m pytest tests/unit -q --no-cov
run_step "integration-tests" "$PYTHON_BIN" -m pytest tests/integration -q --no-cov
run_step "compose-config" bash -c '
    POSTGRES_PASSWORD=ci-dummy-password \
    REDIS_PASSWORD=ci-dummy-redis-password \
    SECRET_KEY=ci-dummy-secret-key-32-characters-minimum \
    INTERNAL_API_KEY=ci-dummy-internal-key-32-characters \
    SANDBOX_BROKER_TOKEN=ci-dummy-broker-token-32-characters-minimum \
    GRAFANA_PASSWORD=ci-dummy-grafana-password \
    docker compose --env-file .env.example -f docker-compose.yml config -q
'
if [ "$SKIP_PIP_AUDIT" = "1" ]; then
    RESULTS+=("SKIP  pip-audit (SKIP_PIP_AUDIT=1)")
else
    run_step "pip-audit" "$PYTHON_BIN" -m pip_audit -r requirements.txt --progress-spinner off
fi
run_step "sbom" "$PYTHON_BIN" scripts/generate_sbom.py build/kraken-sbom.json

echo "=== [Kraken CI] summary ==="
printf '%s\n' "${RESULTS[@]}"
