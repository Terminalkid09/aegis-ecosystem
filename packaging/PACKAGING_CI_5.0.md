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
| PowerShell parser on `scripts/build-msi.ps1` | **PASS** (`PS_SYNTAX_OK`); unsigned path executed in the Windows MSI check below |
| Action pin check on both modified workflows | **PASS**: 0 unpinned `uses:` |
| RDP capability probe on disposable unprivileged containers using the existing local `aegis-kraken-rdp:local` image (no host mounts, `--network none`, no published ports, removed after) | **PARTIAL PASS**: with the allowlist the container stays up, `xrdp` listens on 3389, `xrdp-sesman` starts, `xrdp-sesrun` returns `created session` / `auth_start_session`; without any caps the container exits 1; without `DAC_OVERRIDE` it exits; without `FOWNER` root `chmod` on a user-owned file fails; without `KILL` root cannot signal a user process (`Operation not permitted`). Full authenticated Xorg/XFCE session: **not verified** — the local image lacks `/usr/lib/xorg/Xorg` (image was not rebuilt by policy). |

## Windows MSI unsigned validation (2026-12-25)

Local tools used: existing WiX 5.0.2 (`../aegis-ecosystem/.tmp/wix5/wix.exe`,
read-only), cached `WixToolset.Util.wixext 5.0.2`, PowerShell 5.1, Go 1.27.4,
Python 3.15. No system dependency, certificate, service, or WiX extension was
installed.

**PASS**
- Built `aegis-agent.exe` from worktree `aegis-agent/` sources for
  `windows/amd64` (`CGO_ENABLED=0`, `-trimpath`, `-X main.buildVersion=5.0.0`):
  PE32+ x64, 9,009,152 bytes, SHA-256
  `9845938ebafb9147d254112e5618fcedbc7a98b438a9da16af394cb04dd68e54`.
- Built `aegis-etw.exe` from a copy of worktree `aegis-ebpf/` sources inside a
  disposable unprivileged Debian bookworm container with MinGW: PE32+ x64,
  262,070 bytes, SHA-256
  `64f3da7a131568829c6a7b15f440e5f7fbd127c5970860439940ddbfd9ed1824`;
  `requireAdministrator` present (1 occurrence), `asInvoker` absent. Source
  tree was not changed.
- Ran `scripts/build-msi.ps1 -Version 5.0.0 -OutDir <temp> -AgentSource
  <temp>\aegis-agent.exe -EtwSource <temp>\aegis-etw.exe` without signing flags
  via PowerShell with the existing WiX on `PATH`: unsigned MSI
  `aegis-agent-5.0.0-x64.msi` (3,616,768 bytes), SHA-256
  `24a2fc28c82461dd63f32803c9b8de9fb1a30532d9116d3ccaa335f6514113a8`;
  signing sidecar reports `mode=unsigned`, `status=NotSigned`, matching hash;
  `.sha256` sidecar is one LF-terminated line matching the MSI hash; no
  signing cert cmdlets were executed and no install/uninstall was run.
- Read-only inspection with `wix.exe msi decompile ... -x <temp>` and payload
  checks: product `Aegis Agent` version `5.0.0`, manufacturer `Aegis`, upgrade
  code `{E1D75D17-77C3-4DE8-BAEC-7EE984BB4CC2}`, `BRAIN_URL`
  `https://aegis.local`; components `AgentBinary`, `AgentEnv`, `AgentEtw`,
  `DataDirectory` (all 64-bit) and feature `MainFeature` includes all four;
  `INSTALLFOLDER` under `ProgramFiles64Folder` = `Aegis` and `DataFolder`
  under `CommonAppDataFolder` = `Aegis`; files `aegis-agent.exe` (AgentBinary)
  and `aegis-etw.exe` (AgentEtw) under the install folder; service `AegisAgent`
  auto/ownProcess with stop/remove control; 5 system environment values;
  `CleanupDecoys` custom action; extracted `AgentExe` and `EtwExe` are
  byte-identical to the worktree-built inputs; extracted ETW helper keeps
  `requireAdministrator`.
- Before/after read-only snapshot across the unsigned build: unchanged
  `AegisAgent` service (`Running`/`Automatic`), user and machine `My` cert
  thumbprint lists, and `C:\Program Files\Aegis` entries (4 entries); build
  installed nothing and changed no certificate, service, or system state.
- Temporary build input/output, helper source copy, decompiled files, and
  scripts were removed; worktree returned clean before this docs update.

**FAIL**
- None in this local unsigned Windows MSI check.

**NOT VERIFIED**
- MSI install/uninstall/upgrade, service behavior, production signing, and
  hosted `packaging.yml` Windows/Linux jobs: not executed by policy in this
  lane.
- Full authenticated RDP/Xorg session: still blocked by the local image lacking
  `/usr/lib/xorg/Xorg`.

## Not run / limits

- No GitHub Actions run (no push); packaging.yml and ci.yml changes, including
  hosted helper artifact upload/download, are not validated by a hosted runner
  in this lane.
- No Windows MSI install/uninstall/upgrade or production signing; no real
  `dpkg -i` clean-host install; no clean-host Aegis/Kraken join; no HA or
  production signing. Local unsigned Windows MSI build/inspection is recorded
  above.
- No live S3/MinIO round trip; no full RDP login session.
- No host toolchain installation: local `aegis-etw.exe` and MSI checks used
  MinGW only inside a disposable container and the existing host WiX/PowerShell
  tools; hosted workflow steps reuse the proven `release` commands.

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

## Integration branch plan (pending; not applied)

Do not merge or cherry-pick Brain, frontend, sensors, or Kraken branches until
Cristian supplies the final SHAs and each worker declares its branch ready.
When those arrive, use a separate local worktree/branch (for example
`integration/5.0-local` created from the agreed base without checking out,
moving, or committing to `dev` or `main`):

1. Record the base SHA and the four final component SHAs in the integration
   branch; verify each worktree is clean and matches its declared SHA.
2. Include these Packaging/CI commits, then integrate each ready component
   branch by its pinned SHA one at a time; do not rewrite `dev`/`main`.
3. After each step rerun the packaging/CI contracts, Compose checks, chunk
   budget gate, unsigned MSI inspection, and deb/helper checks. Leave full
   install, production signing, live S3, and full RDP to hosted/manual gates.
4. Confirm the integrated tree in the separate branch, then ask for explicit
   approval before any update to `dev`/`main`, push, tag, or deploy. Until the
   final SHAs and written readiness arrive, this plan stays pending and no
   integration branch is created.
