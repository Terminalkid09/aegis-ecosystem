#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# One verification entry point per workstream, so every agent reports the same
# way and the orchestrator can re-run whatever a worker claims is done.
#
#   scripts/ws_check.sh --list
#   scripts/ws_check.sh w0 | s | a | g | r | k | l | u | dt | sa | sk | n | p | d | c | q
#   scripts/ws_check.sh all
#
# Exit status: 0 only when every selected check passed. A check whose tool is
# not installed is reported as SKIP, never as ok.

set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2

PY=""
for cand in .venv315/Scripts/python.exe .venv315/bin/python .venv/bin/python; do
    if [ -x "$cand" ]; then PY="$ROOT/$cand"; break; fi
done
if [ -z "$PY" ]; then
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1; then PY="$(command -v "$cand")"; break; fi
    done
fi
[ -n "$PY" ] || { echo "ws_check: no python interpreter found" >&2; exit 2; }

PASS=0; FAIL=0; SKIPPED=0
FAILED=()

report_result() {
    local id="$1" status="$2" out="$3"
    if [ "$status" -eq 0 ]; then
        printf 'ok\n'
        PASS=$((PASS + 1))
    else
        printf 'FAIL (exit %s)\n' "$status"
        FAIL=$((FAIL + 1))
        FAILED+=("$id")
        printf '%s\n' "$out" | tail -n 25 | sed 's/^/                 /'
        # Six streams run the same brain suite: say whose file broke.
        if [ "$id" = "aegis-tests" ]; then attribute_brain_failure "$out"; fi
    fi
}

# attribute_brain_failure <output> — maps the failing files to the workstream that
# owns them (CONTRACTS C9), so one red is not claimed by five workers at once.
attribute_brain_failure() {
    local out="$1" f stream=""
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        case "$f" in
            app/rules/*|app/services/heuristic_engine.py|app/services/anomaly_engine.py|\
            app/services/correlation.py|app/services/incident_grouping.py|\
            app/services/suppressions.py|app/services/detection_context.py|\
            tests/test_detection*|tests/test_rule*) stream="WS-DT" ;;
            app/services/policy/*|app/api/v1/policy.py|tests/test_policy*) stream="WS-N" ;;
            app/services/honeytoken/*|app/api/v1/honeytoken.py|tests/test_honeytoken*) stream="WS-H" ;;
            *) [ -n "$stream" ] || stream="WS-A" ;;
        esac
        printf '                 at %s\n' "$f"
    done <<< "$(printf '%s\n' "$out" | grep -oE '(app|tests)/[A-Za-z0-9_/]+\.py' | sort -u | head -n 8)"
    if [ -n "$stream" ]; then
        printf '                 attributed to: %s (CONTRACTS C9)\n' "$stream"
    fi
}

# run <id> <command...> — runs in the repository root
run() {
    local id="$1"; shift
    local out status
    printf '%-16s ' "$id"
    out="$("$@" 2>&1)"; status=$?
    report_result "$id" "$status" "$out"
}

# run_in <dir> <id> <command...> — runs in <dir>, so a failing suite is counted
run_in() {
    local dir="$1"; shift
    local id="$1"; shift
    local out status
    printf '%-16s ' "$id"
    out="$( cd "$dir" && "$@" 2>&1 )"; status=$?
    report_result "$id" "$status" "$out"
}

skip() {
    printf '%-16s SKIP (%s)\n' "$1" "$2"
    SKIPPED=$((SKIPPED + 1))
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

# --- individual checks ------------------------------------------------------

check_lint() {
    run lint "$PY" -m ruff check aegis-brain/app aegis-brain/tests
}

check_aegis_tests() {
    run_in aegis-brain aegis-tests "$PY" -m pytest tests -q
}

check_kraken_tests() {
    run_in services/kraken kraken-tests "$PY" -m pytest tests -q
}

check_frontend_lint() {
    run_in frontend frontend-lint npm run lint
}

check_frontend_build() {
    run_in frontend frontend-build npm run build
}

check_agent() {
    # The WS-S packages are excluded on purpose: WS-G must not go red for code it
    # does not own (CONTRACTS C9). Their own tests follow as dependencies, so a
    # broken shared package still fails here — it is just not reported as WS-G's.
    run_in aegis-agent agent-tests bash -c '
        pkgs="$(go list ./... | grep -vE "internal/(telemetry|kernel|networkscan|event)$|internal/guard/(etw|fim|monitor|yara|honeytoken)$")"
        [ -n "$pkgs" ] || { echo "go list produced no packages"; exit 2; }
        go vet $pkgs && go test $pkgs'
}

# Sensors: all eight packages WS-S owns, so a red result points at the right
# files and the guard collectors are not left unverified.
check_sensors() {
    run_in aegis-agent sensors bash -c '
        pkgs="./internal/telemetry/... ./internal/kernel/... ./internal/networkscan/... ./internal/event/... ./internal/guard/etw/... ./internal/guard/fim/... ./internal/guard/monitor/... ./internal/guard/yara/..."
        go vet $pkgs && go test $pkgs'
}

# Decision 5 burn-down: `aegis-link` is deleted in Wave 1 (WS-L L3b) and its
# syslog receiver moves into the Brain (WS-A A7). Code and config only — the
# Markdown prose is WS-D's, and `docs/archive/` is history.
check_link_refs() {
    local out count files
    printf '%-16s ' link-refs
    out="$(grep -rniIE 'aegis-link' \
        --include='*.yml' --include='*.yaml' --include='*.ps1' --include='*.sh' \
        --include='*.py' --include='*.go' --include='*.ts' --include='*.tsx' \
        --include='*.json' --include='*.properties' --include='*.bat' \
        --include='*.xml' --include='.env.example' \
        --exclude-dir='.tmp' --exclude-dir='dist' --exclude-dir='release' \
        --exclude-dir='aegis-link' --exclude-dir='__pycache__' \
        --exclude='ws_check.sh' --exclude='audit_report.json' . 2>/dev/null || true)"
    count="$(printf '%s' "$out" | grep -c . || true)"
    files="$(printf '%s' "$out" | cut -d: -f1 | sort -u | grep -c . || true)"
    printf 'info: %s lines in %s files (target 0)\n' "$count" "$files"
}

# Informational on purpose: this is a burn-down, not a gate. A check that is red
# from day one teaches everyone to ignore red, which is the defect this cycle is
# trying to remove. The target is 0 references before the tag.
check_legacy_refs() {
    local out count
    printf '%-16s ' legacy-refs
    out="$(grep -rniE 'aegis-guard|nodetrace' \
        --include='*.yml' --include='*.yaml' --include='*.ps1' --include='*.sh' \
        --include='*.py' --include='*.go' --include='*.ts' --include='*.tsx' \
        --include='*.json' --include='*.toml' --exclude='ws_check.sh' . 2>/dev/null \
        | grep -viE '^\./(\.tmp|aegis-guard|NodeTrace|docs/archive)/' || true)"
    count="$(printf '%s' "$out" | grep -c . || true)"
    files="$(printf '%s' "$out" | cut -d: -f1 | sort -u | grep -c . || true)"
    printf 'info: %s lines in %s files (target 0)\n' "$count" "$files"
}

# Decision 6: continuous flows are metadata only, and packets exist solely
# inside a bounded, audited session. Until WS-R R2 lands this is a burn-down;
# after it, a payload-ish field in the flow package is a failed check, not a
# review note — the schema boundary is enforced by the build, not by memory.
check_flow_capture() {
    local pkg="aegis-agent/internal/flow" out count
    if [ ! -d "$pkg" ]; then
        printf '%-16s info: missing, WS-R R2 creates %s\n' flow-guard "$pkg"
        return
    fi
    # The decision-6 boundary applies to shipped flow code. Test helpers
    # synthesize loopback traffic and payload byte counters on purpose, so
    # they are not part of the guard (production hits remain a hard fail).
    out="$(grep -rniE 'payload|raw_bytes|pcap_data|decrypted' --include='*.go' \
        --exclude='*_test.go' "$pkg" 2>/dev/null \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
    count="$(printf '%s' "$out" | grep -c . || true)"
    if [ "$count" -eq 0 ]; then
        printf '%-16s ok\n' flow-guard
        PASS=$((PASS + 1))
    else
        printf '%-16s FAIL: payload-ish field in %s (decision 6)\n' flow-guard "$pkg"
        printf '%s\n' "$out" | head -n 5 | sed 's/^/                 /'
        FAIL=$((FAIL + 1))
        FAILED+=("flow-guard")
    fi
}

check_docs_links() {
    run docs-links "$PY" - <<'PY'
import re, sys
from pathlib import Path

link = re.compile(r'\[[^\]]*\]\(([^)]+)\)')
bad = []
for path in sorted(Path('docs').rglob('*.md')):
    fenced = False
    for lineno, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if line.lstrip().startswith('```'):
            fenced = not fenced
            continue
        if fenced:
            continue
        for target in link.findall(line):
            target = target.split('#', 1)[0].strip()
            if not target or target.startswith(('http://', 'https://', 'mailto:')):
                continue
            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                bad.append(f'{path}:{lineno}: {target}')
if bad:
    print('\n'.join(bad))
    sys.exit(1)
print(f'ok: {len(list(Path("docs").rglob("*.md")))} documents')
PY
}

check_compose() {
    run compose docker compose -f docker-compose.yml config -q
}

# --- workstream targets -----------------------------------------------------

ws_w0() { check_lint; check_aegis_tests; }
ws_a()  { check_lint; check_aegis_tests; }
ws_dt() { check_lint; check_aegis_tests; }
ws_sa() { check_lint; check_aegis_tests; }
ws_n()  { check_lint; check_aegis_tests; }
ws_c()  { check_lint; }
ws_k()  { check_kraken_tests; }
ws_sk() { check_kraken_tests; }
ws_d()  { check_docs_links; }

ws_s() {
    if need_cmd go; then check_sensors; else skip sensors "go not on PATH"; fi
    if [ -f docs/EVENT_SCHEMA_V2.md ]; then
        printf '%-16s ok\n' schema-doc
        PASS=$((PASS + 1))
    else
        # Informational until WS-S S5 promotes the archived copy into a live
        # document; the real gate is the schema validation test S5 adds.
        printf '%-16s info: missing, S5 promotes docs/archive/EVENT_SCHEMA_V2.md\n' schema-doc
    fi
}

# Decision 9: WS-H ships in Wave 2, so until its package exists the check is
# informational. The brain suite already covers the registry and the alert;
# the event kind itself is reserved by WS-S S7 and asserted there.
ws_h() {
    check_lint
    check_aegis_tests
    if [ -d aegis-agent/internal/guard/honeytoken ]; then
        if need_cmd go; then
            run_in aegis-agent honeytoken bash -c '
                go vet ./internal/guard/honeytoken/... && go test ./internal/guard/honeytoken/...'
        else
            skip honeytoken "go not on PATH"
        fi
    else
        printf '%-16s info: missing, WS-H H1 creates the package\n' honeytoken
    fi
}

ws_l() {
    check_legacy_refs
    check_link_refs
    check_lint
    check_aegis_tests
}

ws_g() {
    if need_cmd go; then check_agent; else skip agent "go not on PATH"; fi
}

ws_r() {
    if need_cmd go; then check_agent; else skip agent "go not on PATH"; fi
    check_flow_capture
}

ws_u() {
    if ! need_cmd npm; then
        skip frontend "npm not on PATH"
        return
    fi
    check_frontend_lint
    if [ -d frontend/node_modules ]; then
        check_frontend_build
    else
        skip build "frontend/node_modules missing (npm ci)"
    fi
}

ws_p() {
    check_docs_links
    run release-signing-tests "$PY" -m pytest scripts/tests/test_verify_release_signatures.py scripts/tests/test_release_signing.py -q
    if need_cmd docker; then check_compose; else skip compose "docker not on PATH"; fi
    for s in scripts/build-deb.sh scripts/build-server-deb.sh install.sh; do
        [ -f "$s" ] || continue
        run "bash -n $s" bash -n "$s"
    done
}

ws_q() {
    skip evidence "no local check: runs on a host via scripts/soak_7d.py"
    # The tree five other briefs write into has to exist before they can.
    if [ -d docs/benchmarks/5.0 ]; then
        printf '%-16s ok\n' benchmarks-dir
        PASS=$((PASS + 1))
    else
        printf '%-16s info: missing, WS-Q Q0 creates it\n' benchmarks-dir
    fi
}

# --- dispatch ---------------------------------------------------------------

case "${1:---list}" in
    --list)
        cat <<'TXT'
usage: scripts/ws_check.sh <target> [target...]

targets:
  w0  evidence foundation  (lint + brain tests)
  s   Sensors              (go vet + go test on the 8 WS-S packages + schema doc)
  a   Aegis backend        (lint + brain tests)
  g   Aegis agent          (go vet + go test, WS-S packages excluded)
  r   Flow visibility      (agent tests incl. internal/flow + the metadata-only guard)
  k   Kraken backend       (kraken tests)
  l   Legacy removal       (legacy counts + lint + brain tests)
  u   Frontend             (oxlint + vite build)
  dt  Detection quality    (lint + brain tests; numbers live in WS-Q files)
  sa  Security, Aegis      (lint + brain tests)
  sk  Security, Kraken     (kraken tests)
  n   Network visibility   (lint + brain tests)
  h   Decoy bait           (lint + brain tests + the honeytoken package)
  p   Packaging            (docs links + compose config + shell syntax)
  d   Docs                 (relative markdown links)
  c   Cleanup              (lint)
  q   Evidence             (benchmarks dir presence; the numbers are host work)
  all every target above
TXT
        exit 0
        ;;
    all)
        targets=(w0 s g r k l u dt sa sk n h p d c q)
        ;;
    *)
        targets=("$@")
        ;;
esac

for target in "${targets[@]}"; do
    fn="ws_${target}"
    if ! declare -F "$fn" >/dev/null 2>&1; then
        echo "ws_check: unknown target '$target' (see --list)" >&2
        exit 2
    fi
    printf '\n== %s ==\n' "$target"
    "$fn"
done

printf '\n== summary: %d ok, %d failed, %d skipped ==\n' "$PASS" "$FAIL" "$SKIPPED"
if [ "$FAIL" -ne 0 ]; then
    printf 'failed: %s\n' "${FAILED[*]}"
    exit 1
fi
exit 0
