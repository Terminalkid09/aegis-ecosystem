# Packaging/CI integration lane — 5.0 (2026-12-25)

Branch: `feat/packaging-ci` (worktree separate from `dev`/`main`), base `532eda3`.
No application owner files (Brain, frontend UI, agent, Kraken app, C5 contracts,
Pillow requirements) were changed. No active stack on `127.0.0.1:13000` was
started, stopped or rebuilt; no push, merge, tag or deploy was done.

## Changes

- `packaging/server/kraken/docker-compose.yml`: pass through all documented
  `OBJECT_STORE_S3_*` variables from the packaged `KRAKEN_OBJECT_STORE_S3_*`
  env names; RDP service now has `cap_drop: ALL` and only
  `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`, `SETGID`, `SETUID`.
- `packaging/server/kraken/kraken-env.sh`: add empty/default S3 keys to the
  generated env template; no secret values are added.
- `packaging/server/kraken/README.md`: document the S3 variables and RDP
  isolation.
- `.github/workflows/packaging.yml`: new `packaging_kernel_helpers` job builds
  `aegis-etw.exe`, `aegis-collector`, `aegis_exec.bpf.o` with the same commands
  as the release job, verifies them, and uploads one artifact. Test and
  production Windows/Linux jobs download it; MSI jobs pass `-EtwSource` and
  verify install/uninstall of `aegis-etw.exe`; deb jobs verify helper payload
  and `Depends`; clean-host deb install installs `libbpf1`, `libelf1`, `zlib1g`.
- `aegis-agent/packaging/linux/DEBIAN/control` + `scripts/build-deb.sh`:
  declare `libbpf1, libelf1, zlib1g` runtime deps for the packaged collector
  and strip CRLF from generated control fields.
- `scripts/build-msi.ps1`: write the `.sha256` sidecar with LF (was CRLF on
  Windows PowerShell), so `sha256sum -c` works on Linux.
- `.github/workflows/ci.yml`: separate `frontend_bundle_budget` job builds the
  frontend and runs `scripts/check_frontend_chunk_budget.py --limit-kib 250`.
- `scripts/check_frontend_chunk_budget.py`: fails closed when the build output
  is missing/empty or any JS/CSS chunk exceeds 250 KiB gzip (deterministic
  level 9, `mtime=0`); ignores source maps.
- `scripts/tests/test_packaging_ci_contracts.py`: static and functional checks
  for the items above.
- `packaging/server/README.md`: updated endpoint payload table and linked this
  report.

## Local results

| Check | Result |
|---|---|
| `python -m pytest scripts/tests/test_packaging_ci_contracts.py scripts/tests/test_server_packaging.py -q` | **PASS**: 24 passed (7 new + 17 existing) |
| `docker compose -f packaging/server/kraken/docker-compose.yml config --format json` with fake env/secrets | **PASS**: S3 values map to `OBJECT_STORE_S3_*`; RDP has `cap_drop: [ALL]` and the six allowlisted caps; no container started |
| `python scripts/check_frontend_chunk_budget.py --dir ../aegis-ecosystem/frontend/dist/assets --limit-kib 250` (existing local dist, read-only) | **PASS**: 62 chunks, largest `DashboardOverview-D9xRCK8n.js` 104.63 KiB gzip |
| `python scripts/check_compose_limits.py` | **PASS** |
| Disposable unprivileged Debian bookworm container: `scripts/build-deb.sh` with a fake `AGENT_BIN`, `SKIP_SIGN=1`, `VERSION=5.0.0-ci-contract` | **PASS**: unsigned deb built; `Depends` fields contain `ca-certificates, libbpf1, libelf1, zlib1g`; no CR in `dpkg-deb --field` output |
| `bash -n scripts/build-deb.sh`, `sh -n packaging/server/kraken/kraken-env.sh`, `python -m py_compile scripts/check_frontend_chunk_budget.py` | **PASS** |
| PowerShell parser on `scripts/build-msi.ps1` | **PASS** (`PS_SYNTAX_OK`); script not executed |
| Action pin check on both modified workflows | **PASS**: 0 unpinned `uses:` |
| RDP capability probe on disposable unprivileged containers using the existing local `aegis-kraken-rdp:local` image (no host mounts, `--network none`, no published ports, removed after) | **PARTIAL PASS**: with the allowlist the container stays up, `xrdp` listens on 3389, `xrdp-sesman` starts, `xrdp-sesrun` returns `created session` / `auth_start_session`; without any caps the container exits 1; without `DAC_OVERRIDE` it exits; without `FOWNER` root `chmod` on a user-owned file fails; without `KILL` root cannot signal a user process (`Operation not permitted`). Full authenticated Xorg/XFCE session: **not verified** — the local image lacks `/usr/lib/xorg/Xorg` (image was not rebuilt by policy). |

## Not run / limits

- No GitHub Actions run (no push); packaging.yml and ci.yml changes are not
  validated by a hosted runner in this lane.
- No Microsoft Windows MSI build/install/uninstall; no real `dpkg -i` clean-host
  install; no clean-host Aegis/Kraken join; no HA or production signing.
- No live S3/MinIO round trip; no full RDP login session.
- Build steps that download toolchains (MinGW, Debian apt, eBPF container) were
  not executed locally; they reuse the proven commands from `ci.yml` `release`.

## Handoffs to other owners

- **Kraken owner**: SK-14 compose gap is fixed on `feat/packaging-ci` (S3
  pass-through + RDP capabilities); review/merge on integration. SK-10 remains
  open: `pillow 13.0.0` (`GHSA-rr9w-vmjp-9cg9` / CVE-2026-137940) has no
  published 13.1.0, `pip_audit` still exits 1; no suppression was added.
- **Sensors owner**: packaging now builds and verifies `aegis-etw.exe`,
  `aegis-collector`, `aegis_exec.bpf.o` via the `aegis-ebpf/Makefile`; deb
  `Depends` is `ca-certificates, libbpf1, libelf1, zlib1g`; the CRLF findings in
  the deb `control` and MSI `.sha256` sidecar are fixed in packaging support.
  Live sensor gates remain owned by the sensor lane.
- **Frontend/Ember owner**: no UI code changed. CI now has a separate
  `frontend_bundle_budget` job (`<=250 KiB` gzip per JS/CSS chunk). Update
  `docs/benchmarks/5.0/ui-audit.md` CI status after the first hosted run.
- **Brain owner**: no Brain code or contract changed. API/UI mismatches from the
  read-only map (alerts disposition contract, pagination fields, 25/50 telemetry
  fields, rate-limit headers) remain for Brain/UI owners; C5 is untouched.
