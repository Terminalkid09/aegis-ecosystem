# Release checklist — Aegis 5.0.0

Use this list for the final RC and the `v5.0.0` tag. A box is ticked only when
its command output is attached to the release record; an unticked box is an
open gate, not a reminder. Commands run from the repository root on a clean
checkout of the tagged commit.
## 0. Inputs that must exist before starting

The approved product target is broad Aegis GA with **zero monetary spend**
(the 5.0 free-only profile decision in `docs/RELEASE_SIGNING.md` §5 applies to
signing/distribution; it does not classify the release as GA by itself).
Signing metadata (for example `self-signed`, `test`, `keyless`, or `production`)
describes an artifact's technical trust mode; it does not by itself decide
whether the product release is called GA or pilot. Release notes must state the
actual Windows trust prompts and operator-managed certificate path. Do not buy
certificates or claim public Windows trust. Use a Microsoft Store route only if
its no-cost eligibility and end-to-end distribution are verified; otherwise the
zero-cost direct-download path and its limitations must be explicit. Any change
to this target requires a new user decision.

- [ ] The release candidate uses only signing/distribution paths that cost
      zero: no paid Authenticode certificate, paid store fee, or other purchase.
      Record exact mode per artifact (including cosign bundle, GPG sidecar,
      Windows MSI certificate and unsigned artifacts), verifier command/output,
      and the Windows trust/onboarding instructions. GPO/Intune is an optional
      operator-managed trust path, not assumed to exist. A route is not included
      in the support matrix until eligibility and lifecycle are verified.
- [ ] The release classification (GA vs pilot) is approved from the feature and
      release gates, not inferred solely from the signing mode. Never relabel an
      artifact's signing metadata or describe self-signed MSI as publicly trusted.
- [ ] Paid operator keys are not a required input for the approved zero-budget
      release. If an optional paid signing path is separately selected in the
      future, run `python scripts/signing_preflight.py --profile all` and verify
      that it is isolated from the default no-cost path.
- [ ] Dedicated soak host is reserved, with the RC image digest and a
      sampling gap monitor. Wall clock is not compressed.
- [ ] `docs/benchmarks/5.0/soak-7d.md`, `scale-100x5000.md` and
      `consumption.md` contain the final-tree runs with raw output paths.
- [ ] Real UEBA corpus checksum and label provenance are recorded, or the
      release text says "lab-only corpus; no production detection-rate claim".

## 1. Pre-tag verification (clean tree)

- [ ] `git status --short` is empty and `git rev-parse HEAD` is recorded.
- [ ] `bash scripts/ws_check.sh all` exits 0 (or names only the documented
      hardware/external skips).
- [ ] `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests -q`
      is green; Linux CI is the second platform.
- [ ] `cd services/kraken && python -m pytest tests/unit tests/integration -q --no-cov`
      is green (or the mounted local-container command in `docs/PLAN_5.0/STATUS.md`).
- [ ] `cd frontend && npm run lint && npx tsc -b && npm run build` is green and
      the largest gzipped route chunk is ≤ 250 kB.
- [ ] `cd aegis-agent && go test ./...` is green; `gofmt -l` is empty.
- [ ] `python scripts/release-bundle-selftest.py` exits 0.
- [ ] `python scripts/release-smoke.py --require-agent` (on a staged release
      directory) exits 0, or is run on the tag bundle after upload.
- [ ] `python scripts/test_sandbox_isolation.py` passes (CI builds the image).
- [ ] `python scripts/check_compose_limits.py` and
      `python scripts/check_compose_overlays.py` exit 0.
- [ ] `docs/RELEASES.md` asset table has one line per published asset and the
      count is stated (reference: 70 assets on `v4.3.0`; 5.0.0 count recorded
      at tag).
- [ ] `python scripts/verify_release_signatures.py --tag v5.0.0 --allow-pilot`
      is used only when the actual artifact modes require it; the flag is a
      verifier allowance and does not itself classify the product release as a
      pilot. Record the exact artifact modes and verifier result. Never omit a
      required check or call an unverified package trusted.
- [ ] `docs/SECURITY_REVIEW_5.0.md` and
      `docs/SECURITY_REVIEW_KRAKEN_5.0.md` have no open Critical/High finding.

## 2. Packaging matrix (verify before the tag)

- [ ] `aegis`, `kraken`, `aegis-suite` packages are built from the same commit;
      the workflow emits `Commit: ${{ github.sha }}` in both platform jobs and
      in the signing manifest / release body. If the workflow emits
      `PILOT_SIGNING.txt`, preserve its filename for compatibility but do not
      infer the product release classification from that filename alone.
- [ ] Windows: clean-host MSI install/uninstall passes on `windows-latest`
      (elevated upgrade needs an operator host; record `not executed` with the
      missing UAC host if no runner has the previous published 4.3.0 MSI).
      If the selected artifact is self/test-signed, verify the operator
      installation instructions by importing its actual certificate into
      `Cert:\LocalMachine\Root` and `Cert:\LocalMachine\TrustedPublisher`
      before install (GPO/Intune only where already available).
- [ ] Linux: clean-host deb and RPM install/uninstall pass; upgrade from the
      published 4.3.0 package to 5.0.0 preserves data and stays healthy.
      If the published artifact is unreachable, record `not executed` and name
      the missing artifact; never hand-build an old package and call it 4.3.0.
- [ ] OpenWrt ipk builds for `x86_64`, `aarch64`/`arm64` and `armv7`
      (`GOARCH=amd64|arm64|arm`, `GOARM=7`) plus optional `mipsle`; each
      architecture is marked executed or `not executed` with the missing
      device named.
- [ ] `python scripts/build-opkg.sh` output artifacts are attached by
      `packaging.yml`; `aegis-agent_<tag>_x86_64.ipk` is still present for
      `aegisctl update`.
- [ ] Offline OCI images (`aegis-images.tar.gz` or `.part-*`) are in the
      manifest/checksums, and `docker load` was verified on an offline host
      (or marked `not executed` with the missing host).
- [ ] `kraken` scenario/profile install smoke passes; policy engine smoke is
      dry-run only (`--check` / `dry_run`); neither mutates host firewall rules.

## 3. Tag run

- [ ] Create the tag on the approved commit: `git tag -a v5.0.0 -m "Aegis 5.0.0"`
      and push the tag only after approval (`git push origin v5.0.0`).
- [ ] Wait for `Release Artifacts` and `Endpoint Packaging` on the tag. The tag
      run must be green on the first attempt.
- [ ] Record the run URL and the commit SHA from the release body.
- [ ] Verify the signing manifest and every package mode against the actual
      artifact (`self-signed`/`test`/`unsigned`/`keyless`/`production`); do not
      relabel modes. Attach all public verification material required by the
      selected free path. The manifest's filename does not classify the release.
- [ ] Production Linux server debs come from `production_linux_server`; the
      job is required only if the approved release profile actually uses
      production GPG signing and its required inputs are available at zero cost.
      Otherwise publish only artifacts built by the approved no-cost workflow,
      preserve their true `mode` metadata and verify each sidecar. Never mix a
      self-signed package into an asset set represented as uniformly
      production-signed.

## 4. Post-publication verification (last gate before announcing)

- [ ] Download assets into a clean directory:
      `gh release download v5.0.0 --dir verify-v5`
- [ ] Run:
      `python scripts/verify_release_signatures.py --tag v5.0.0 --allow-pilot`
      when required by the actual free artifact modes (the option does not
      classify the whole release as pilot). The verifier must check LF-only
      `SHA256SUMS.txt`, the cosign keyless
      bundle identity, package sidecars and modes, MSI timestamp, and GPG
      signatures for deb/rpm.
- [ ] Run:
      `python scripts/release-smoke.py verify-v5 --require-agent --require-image-sboms --allow-self-signed`
      when required by the actual artifact modes. This verifier allowance does
      not classify the overall release as pilot; record the exact mode and result.
- [ ] Run: `python scripts/release-bundle-selftest.py`
- [ ] Check the release page asset count against `docs/RELEASES.md`; every
      extra/missing asset is explained before announcement.
- [ ] Record the 20 consecutive green gate dispatches in `docs/RELEASES.md`.
- [ ] Write the final `CHANGELOG.md` and release notes with four explicit
      sections: proven, not proven, operator input required, not allowed.

## 5. Known inputs that cannot be supplied by the repository

- Paid signing keys/certificates are excluded by the zero-spend decision; do not
  treat their absence as permission to spend or silently downgrade trust claims.
- A no-cost Windows distribution route with public trust is not assumed. Verify
  Store eligibility/fees if proposing that route; otherwise document the direct
  download warning and operator-managed certificate path honestly.
- Elevated Windows host for the 4.3.0 → 5.0.0 MSI upgrade (P5).
- Second host / managed PostgreSQL+Redis for failover (P6).
- `pg_stat_statements` on the production database (P7).
- Real operator UEBA corpus with labels and SHA-256 (U4).
- Live pfSense/AWS endpoints, OpenWrt hardware, MDM tenant, and elevated
  Windows/Linux hosts for live policy/capture.

## 6. Stato gate al 2026-12-28 (non una dichiarazione di GA)

- **RISOLTO (2026-12-28)**: `pip_audit` Kraken per `pillow 13.0.0` / `CVE-2026-137940` chiuso rimuovendo `reportlab==4.2.0` in `648a4dd`; i PDF testuali/tabelle usano il writer stdlib `app/services/pdf_writer.py` (nessun import `PIL`/`reportlab`, verificato in subprocess), `pil_guard.py` è rimosso, `pip-audit -r requirements.txt` exit 0 (`No known vulnerabilities found`), SBOM 81 componenti senza `pillow`; nessuna soppressione, allowlist o accettazione del rischio.
- **Codice 5.0 / residuo NOT TESTED**: update remoto agente `f9e1d36` (verifica Ed25519/URL/SHA/versione/allowlist, journal sigillato, apply atomico, boot health, rollback, anti-downgrade/replay, helper Windows) coperto da `go test ./...` e test Linux in container disposable; sostituzione reale del servizio Windows elevato + reboot e test su host Linux systemd reale restano **NOT TESTED**. F-03 chiuso a livello di codice, aperto come gate live.
- **NOT STARTED / BLOCKED**: soak 7 giorni. Tentativo `2026-12-20-7d-rc` fallito dopo 88 campioni / 26.287 s con 6 errori HTTP e nessun report finale; nuovo tentativo `2026-12-28-7d-rc2` preparato (RC `f9e1d36`, soglie e piano in `docs/benchmarks/5.0/soak-7d.md`) ma non avviato: `/dev/kvm` assente in WSL2 e VM `aegis-gate` ferma con sorgenti/immagini del 2026-12-20.
- **BLOCKED / NOT TESTED**: CI remota su `dev`; verifica fast-forward ok (`00f3c64` 421 avanti a `origin/dev` `b04d798`), ma `git push origin dev` rifiutato GH006 (serve PR + 7 status check), remoto invariato; serve decisione su branch topic/PR.
- **Aperti/non provati**: R6 CPU, G8/G10/G11/G12, host Windows elevato, OpenWrt, K8s/HA, CAPE, screen reader reale, OIDC reale, Telegram reale, firma/packaging/clean install, E2E Playwright dopo l'ultima modifica Brain (run clean2 76 passed/14 skipped prima del tweak OTA in `deploy.py`). Evidenza dettagliata in `docs/PLAN_5.0/STATUS.md` voce 2026-12-28. GA NON raggiunta.

### Aggiornamento PR #52 — 2026-12-28

- PR #52 (`ci/5.0-dev-integration-20261228` -> `dev`) aggiornata a `648a4dd`: ReportLab/Pillow rimossi e PDF nativi stdlib; `Kraken Build & Test` PASS su `648a4dd` (lint, unit, integration, `pip-audit`, build immagini) nelle due run CI.
- Fix CI in `7e13405` (già nel branch): helper ETW preservato nell'artefatto kernel-helpers; `Packaging Windows (test-signed MSI)` e clean-host install MSI/deb/RPM/server PASS.
- Il merge in `dev` resta subordinato a tutti i required check verdi sullo SHA finale; nessun bypass/force-push, `main` intatto.
- Live 13000: dopo il passaggio WSL a NAT la porta risponde dall'host; GET root/login/asset/health e browser headless (Playwright + Edge) OK, versione live `4.3.0` (non candidata 5.0), `/api/v1/auth/me` 401 atteso, POST automatico `/api/v1/auth/remember` bloccato lato browser per il vincolo read-only; nessuna modifica a container/dati/volumi.

### Aggiornamento corsia Agents/Network — 2026-12-31 (non una dichiarazione di GA)

- **RISOLTO (2026-12-31)**: R6 CPU ≤5% **PASS** su WSL Ubuntu nativo 2 vCPU dedicato (1x 3.30%, 2x 4.45%, 10k concorrenti 4.07% media; 0 missing/0 source drop); evidenza `docs/benchmarks/5.0/raw/apn-r6-2026-12-31-wsl-final/`. Resta storico il FAIL del 2026-12-30; il soak 7 giorni non è stato eseguito (sospeso per decisione operatore) e non è dichiarato PASS.
- **RISOLTO (2026-12-31)**: paginazione `GET /api/v1/flows` + console (limit 100, total/offset/next esatti), E2E live 78/78 con `cleanup_ok=true` (`raw/flow-e2e-pagination-20261231/`), K8s/HA 3 nodi kind (`raw/k8s-ha-kind-20261231/`), failover multi-host WSL (`raw/w3-multihost-20261231/`), Windows R3/R8 live su VM disposable (`raw/win-r8-live-20261231/`); dettagli e limiti in `docs/PLAN_5.0/STATUS.md` blocco 2026-12-31.
- **RISOLTO (2026-12-31)**: rinnovo Trivy Python: rimosse 14 CVE risolte (22→8 advisory residue senza fix), rimosso gruppo `wget`; scan delle immagini Brain/frontend ricostruite exit 0 (0 HIGH/CRITICAL con fix); `pytest aegis-brain/tests/test_trivyignore.py -q` 3 passed; evidenza `raw/trivy-2026-12-31/`.
- **Ancora aperti/non provati**: soak 7 giorni (sospeso), ingest Brain p95/carico sostenuto e spool MB/s, integrazione packaging/CI agente, K8s produzione (Secret completo, PVC RWX, PG/Redis gestiti), Windows ETW full-agent E2E, OpenWrt (fuori scope). GA NON raggiunta.
### Aggiornamento 2026-12-30 — runtime nativo Kraken

- **PASS (Linux/KVM, WSL2, guest Linux disposable):** gate runtime QEMU/KVM
  (7,74 s, cleanup verificato, golden image invariata, 4 probe egress bloccati)
  e gate provider reale (`run_native_detonation` + `vm_preflight`, 9,9 s).
  Evidenze: `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json`,
  `kraken-native-provider-gate-2026-12-30.json`.
- **Default `native`** in config/.env.example/Compose/packaging/CLI; CAPE/HTTP
  opt-in, CAPE non rimosso. L'immagine include QEMU e il gate provider in
  container con `/dev/kvm` e golden image read-only è **PASS** (7,8 s); il
  Compose di default resta fail-closed senza mount KVM/golden. **NON
  TESTATI/BLOCCATI:** guest Windows, `high_interaction`, escape/stress/
  concorrenza su host fisico, host dedicato/worker di produzione, browser/E2E,
  screen reader, review indipendente, benchmark overhead, rimozione CAPE.
- **GA NON raggiunta:** restano anche soak 7 giorni, clean install/join,
  packaging/firma, corpus operatore, K8s/HA e CI remota. Nessun box di questo
  aggiornamento autorizza un tag o un claim GA.

## 7. Local-gate audit — 2026-12-31 (not a GA declaration)

Scope: worktree `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`, branch
`5.0/par-kraken-analysis`; audit started on clean `3120469`
(`docs(kraken): record static v2, CAPE normalization and file analysis
benchmark`). Commits made during the audit: `a9f568c` (`style(agent): gofmt
capture upload test`), `6729083` (`test(agent): allow eBPF helper startup time
on loaded hosts`), `29e440b` (`fix(scripts): scope flow guard to shipped flow
code`), and this document/evidence commit. No tag, merge, reset or deploy was
done; the live stack on `127.0.0.1:13000` and the CAPEv2 VM were not touched.
Raw evidence: `docs/benchmarks/5.0/raw/ga-audit-2026-12-31/`.

Environment: Windows 11 + Git Bash, Python 3.15.2 (`aegis-ecosystem/.venv315`),
pytest 9.2.0, Node v26.13.1, Go 1.27.4, Docker 29.10.2. The worktree has no
own `.venv315` or `frontend/node_modules`; the frontend ran through a temporary
junction to the main checkout's `node_modules` (same `package-lock.json`,
junction removed after the build). There is no `.env` in the worktree; the host
has unrelated PostgreSQL and Redis listeners on `5432` and `6379`.

### 7.1 Gate results

| Checklist item | Result 2026-12-31 | Evidence / note |
|---|---|---|
| §1 clean tree + HEAD | **PASS at start; tree clean after this audit commit** | `git status --short` empty, initial `HEAD` `3120469a5e24c2ef52a020f718d7db7ccf601332` |
| §1 `bash scripts/ws_check.sh all` | **NOT RUN as one command** | The wrapper repeats the Brain suite up to six times and the ~18 min Kraken suite; each component was run separately below. `bash scripts/ws_check.sh r` -> `2 ok, 0 failed` (`ws-check-r.txt`). The one-shot command remains an RC step. |
| §1 Brain `pytest tests -q` | **PASS with disposable PG/Redis; default host command FAILED** | Disposable `postgres:16-alpine` + `redis:7-alpine`, `REQUIRE_INTEGRATION=1`: **1351 passed, 8 skipped, 24 warnings in 458.76 s, exit 0** (`brain-tests-disposable-pg-redis.txt`; containers removed after the run). Default command on this host: 6 failed, 944 passed, 409 skipped in 103.66 s (`brain-tests-default-host-direct.txt`), all 6 with `InvalidPasswordError` against the unrelated PostgreSQL on `5432` (`test_alert_finalization_reliability.py`, `test_remediation_attestation_concurrency.py`); those two files do not skip on auth failure. |
| §1 Kraken `pytest tests/unit tests/integration -q --no-cov` | **PASS (CI run on the same code)** | `SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh`: unit **556 passed, 2 skipped, 26 warnings in 1095.95 s**; integration **55 passed in 31.00 s**; ruff/compileall/js-syntax pass; secret-scan 198 files/0 findings; compose-config pass; SBOM 85 components. Separate `pip-audit -r services/kraken/requirements.txt`: exit 0 `No known vulnerabilities found` (`pip-audit-kraken.txt`). Raw CI: `docs/benchmarks/5.0/raw/full-suite-kraken-2026-12-31.txt`. |
| §1 Frontend lint + `tsc -b` + build; largest gzip route ≤ 250 kB | **PASS** | oxlint: **0 errors, 4 warnings** on 97 files (272 ms); `npx tsc -b` exit 0; `npm run build` exit 0 in 3.04 s; largest gzip route chunk **DashboardOverview 108.70 kB** (index 101.78 kB), below 250 kB. Logs: `frontend-lint.txt`, `frontend-build.txt`. |
| §1 Agent `go test ./...` + `gofmt -l` | **PASS after two test fixes** | Before: `go test ./...` failed twice at `TestStreamEBPFStopsCollectorWhenScannerFails` (1.5 s deadline under full-suite load; isolated run passed in 0.23 s). Fix `6729083` raises the deadlock guard to 5 s; after: **all packages ok, exit 0** (`go-test-after-fix.txt`, internal/agent 27.047 s; before: `go-test-before-fix.txt`). `gofmt -l` in the CRLF worktree (`core.autocrlf=true`) flags 189 files; checking committed LF blobs found **1 unformatted** (`capture_upload_test.go`), fixed by `a9f568c`; recheck **189 files, 0 unformatted** (`static-gates.txt`). |
| §1 `release-bundle-selftest.py` | **PASS** | `[OK] release bundle contract: manifest, checksums and smoke test agree`, exit 0 (`static-gates.txt`) |
| §1 `release-smoke.py --require-agent` on staged release dir | **NOT EXECUTED** | No staged RC release directory/bundle exists without the tag workflow; the bundle contract is covered by the selftest. Run on the staged RC/tag bundle. |
| §1 `test_sandbox_isolation.py` | **PASS** | Docker build + read-only/no-network/bounded/kill-switch checks: `sandbox isolation PASS`, exit 0 (`sandbox-isolation.txt`) |
| §1 `check_compose_limits.py` + `check_compose_overlays.py` | **PASS** | limits `PASS`; overlays base + `prod`, `ha`, `mtls`, `observability`, `kraken-honeypot` all `OK`, `compose overlay check PASS` (`static-gates.txt`, `compose-overlays.txt`). The base `docker compose config` needs the deployment env vars; the overlay checker fills them itself. |
| §1 `docs-links`, release-signing tests, `bash -n`, Brain ruff, flow guard | **PASS** | docs links 160 documents; release-signing tests **11 passed** in 0.23 s (`release-signing-tests.txt`); `bash -n` on `build-deb.sh`, `build-server-deb.sh`, `install.sh` exit 0; Brain ruff `All checks passed!`; flow guard shipped hits **0** (excluded 18 synthetic test-helper hits after `29e440b`). |
| §1 `docs/RELEASES.md` asset table / count | **NOT EXECUTED** | No `v5.0.0` tag assets exist; verify at tag run. |
| §1 `verify_release_signatures.py --tag v5.0.0 --allow-pilot` | **NOT EXECUTED** | No `v5.0.0` tag or release assets; tag creation is out of scope and forbidden here. |
| §1 Security reviews no open Critical/High | **PASS on review documents** | `SECURITY_REVIEW_5.0.md` and `SECURITY_REVIEW_KRAKEN_5.0.md` report no open Critical/High (Aegis SA-01 Medium fixed, SA-02 Low accepted; Kraken SK-02 High fixed). The 2027-01-01 delta review of dynamic assessment/ibrido and the native provider is recorded in `SECURITY_REVIEW_KRAKEN_5.0.md` §11 (SK-26/SK-29 Medium, SK-27/SK-28/SK-30 Low fixed, 72 targeted tests passed plus 36 native runtime tests); the final-tree delta/independent review remains open. |

### 7.2 Open gates not closed by this audit

| Area | State 2026-12-31 | Missing input / blocker |
|---|---|---|
| §0 Zero-cost signing/distribution per artifact + verifier output + Windows trust instructions | **OPEN (tag-time)** | `RELEASE_SIGNING.md` defines cosign keyless, Authenticode/GPG modes and operator-managed trust; no paid certificate is required. Actual artifact modes, verifier output and Windows trust steps can only be recorded on built artifacts. Public Windows trust via a no-cost route is not assumed. |
| §0 Release classification GA vs pilot | **OPEN** | Decided from completed feature/release gates, not from signing mode; GA gates below are still open. |
| §0 Dedicated soak host + final-tree soak/scale/consumption | **OPEN / BLOCKED** | `soak-7d.md`: attempt `2026-12-20-7d-rc` failed (88 samples, 26,287 s of 604,800 s, 6 HTTP errors, no final report); `2026-12-28-7d-rc2` is PREPARED but NOT STARTED (VM off, `/dev/kvm` absent in WSL2, VM snapshot is 2026-12-20 and lacks the RC images). `scale-100x5000.md`: formal 60-min gate PASS on 2026-12-20 VM (`5.0/integration-w3-w4`), not a final-tree run. `consumption.md`: baseline 2026-12-18/19 dev laptop, battery drain not measured; final-tree runs missing. |
| §0 Real UEBA corpus provenance/checksum, or final release text lab-only | **OPEN** | `lab-corpus-v1` has a manifest/checksum but is lab-generated; no operator corpus. Final release notes/CHANGELOG wording is still draft gatekeeper work. |
| §2 Packaging matrix: Windows clean-host MSI install/uninstall + trust; Linux clean-host deb/RPM install/uninstall + published 4.3.0 -> 5.0.0 upgrade; OpenWrt ipk `x86_64`/`aarch64`/`armv7` (+ optional `mipsle`); `build-opkg`/`aegisctl update` ipk; offline OCI images + `docker load`; Kraken scenario/profile install smoke and policy dry-run | **NOT EXECUTED** | Requires package builds from the same commit on clean disposable targets, a genuine published 4.3.0 artifact for the upgrade, OpenWrt/hardware targets, offline host `docker load`, and the tag packaging workflow. Not covered by this audit; recommended next local block. |
| §3 Tag run (tag `v5.0.0`, release workflows green on first attempt, signing manifest, required jobs) | **NOT EXECUTED / BLOCKED** | All earlier gates plus operator approval are required; no `v5.0.0` tag exists and tag push is forbidden in this work. |
| §4 Post-publication verification (download assets, verify signatures, release smoke, selftest, asset count, 20 green dispatches, final notes) | **NOT EXECUTED / BLOCKED** | Depends on §3. |
| §5 Known external inputs | **OPEN** | No-cost Windows public-trust route (Store eligibility unverified); elevated Windows host for 4.3.0 -> 5.0.0 MSI upgrade; second host/managed PG+Redis for HA/failover (K8s/HA); real operator UEBA corpus; live pfSense/AWS, OpenWrt hardware, MDM tenant, elevated Linux/Windows hosts for live policy/capture; native Windows guest BLOCKED and `high_interaction`; screen reader; independent review; full Aegis E2E and Xorg/XFCE/RDP login; 7 real days of soak. |
| §6 Existing status entries + GA | **GA NOT REACHED** | This audit closes only local code gates and fixes; no box above authorises a tag or a GA claim. |

### 7.3 Fixes applied during the audit

- `a9f568c style(agent): gofmt capture upload test` — committed blob was not gofmt-clean.
- `6729083 test(agent): allow eBPF helper startup time on loaded hosts` — preserve the deadlock assertion while removing the Windows full-suite timing flake.
- `29e440b fix(scripts): scope flow guard to shipped flow code` — `ws_check.sh r` now passes; shipped flow code still has 0 payload-ish fields.
- `pip-audit -r services/kraken/requirements-broker.txt` and `-r aegis-brain/requirements.txt`: exit 0, `No known vulnerabilities found` (`pip-audit-additional.txt`).

### 7.4 GA execution plan (ordered)

1. **RC gate one-shot (local/CI, hours):** on a clean RC commit, run the exact
   `bash scripts/ws_check.sh all` with deployment env set, plus
   `release-smoke.py --require-agent` on a staged bundle. Current split evidence
   passes; these two exact invocations are still open.
2. **Packaging lifecycle in disposable targets (next local block, recommended):**
   build deb/RPM/MSI/ipk/offline OCI images from one commit; run clean Debian
   container install/uninstall, Windows MSI clean-host install/uninstall if an
   elevated disposable runner is available, packaged Kraken compose smoke +
   backup/S3 window + policy dry-run, and `docker load` on an offline host/VM.
   Record `executed` or `not executed` with the missing artifact per checklist
   §2; never hand-build a fake 4.3.0 package. Exit: every §2 row has evidence
   or a named external input.
3. **Final-tree performance and 7-day soak (operator host):** freeze the RC
   image digest; rebuild/sync RC images into the soak VM (KVM or accepted TCG);
   start `2026-12-28-7d-rc2` for 604,800 real seconds with the sampling-gap
   monitor; rerun the formal 60-min 100×5000 scale and consumption on the final
   tree; record raw output paths. Exit: complete 7-day report with no gap/error
   and final-tree scale/consumption evidence.
4. **External/operator evidence:** real labelled corpus with SHA-256 or final
   "lab-only corpus; no production detection-rate claim" release text; actual
   zero-cost artifact verification per mode; elevated Windows MSI upgrade;
   OpenWrt builds/devices; live policy/capture providers and MDM; screen reader
   audit; independent review delta; K8s/HA second host; full Aegis E2E and
   Xorg/XFCE/RDP login; native Windows guest and `high_interaction`.
5. **Tag and publication (only after 1–4):** clean tree + recorded HEAD, tag
   `v5.0.0` with approval, green `Release Artifacts`/`Endpoint Packaging` on the
   first attempt, verify signatures and release smoke on downloaded assets,
   asset count/20 green dispatches, final CHANGELOG/release notes with
   proven/not proven/operator input/not allowed sections, then post-publication
   check. No step here authorises skipping an open gate.

## 8. Aggiornamento RC 2026-12-31 sera

Stato registrato dopo il blocco RC locale; `HEAD` di riferimento `1be772b`
(commit codice/docs successivi: `87470b2`, `575cfd7`, `1af3b47`, `1be772b`).
Nessun tag, merge o deploy; push del solo branch `5.0/par-kraken-analysis`
previsto dopo questo blocco.

| Gate / voce §7.4 | Esito 2026-12-31 sera | Evidenza |
|---|---|---|
| §7.4.1 `bash scripts/ws_check.sh all` | **PASS** | 17:06:49Z→18:00:52Z (54m03s), **31 ok, 0 failed, 1 skipped**, exit 0; skip `evidence` è host-only per progetto; PG/Redis disposable 25440/26390, `DATABASE_URL`/`TEST_DATABASE_URL` su `aegis_test`, host `AEGIS_*` rimossi; raw `docs/benchmarks/5.0/raw/rc-gate-2026-12-31/ws-check-all.txt` |
| §7.4.1 bundle staged + `release-smoke.py --require-agent` | **PASS** | Bundle `v5.0.0-rc1` da `1be772b`, 25 file; `[OK] release v5.0.0-rc1 verified: 25 files`, exit 0; raw `docs/benchmarks/5.0/raw/rc-gate-2026-12-31/release-smoke.txt`; non è un bundle firmato o taggato |
| §7.4.2 packaging Debian (4.3.0 pubblicato → 5.0.0) | **PASS (Debian disposable)** | `linux_package_lifecycle.sh` in `debian:bookworm-slim`: **98 checks, 0 failed, exit 0**; fix `575cfd7` helper `offline-runtime.sh` per pacchetto; veri `.deb` 4.3.0 da GitHub Releases con checksum e 5.0.0 ricostruito unsigned; raw `docs/benchmarks/5.0/raw/packaging-lifecycle-2026-12-31/`; Windows MSI/RPM/OpenWrt/offline OCI/boot reale restano `not executed` |
| §7.4.3 preflight soak 1 h in VM KVM | **PASS al 2° tentativo** | Copia `aegis-gate-rc3.qcow2` (KVM 6 vCPU/4 GiB, snapshot `pre-rc2-20261228`) con RC `1be772b` ricostruito (`aegis-brain d69905532d1b`, `frontend b43cf0ab5f1d`, `dnsmasq a3b7a6bb7031`), override `AEGIS_BRAIN_CPUS=3 AEGIS_BRAIN_MEM_LIMIT=1g BRAIN_WORKERS=2`, health ready, Alembic `0034`; tentativo 1 `2026-12-31-preflight-rc3` fallito (errors 15, health_failures 1, timeout client transitori con server healthy, lost 0); tentativo 2 `2026-12-31-preflight-rc3b` **passed=true, failures=[]**, 3601.8 s, 12 campioni, errors 0, health_failures 0, duplicates 0, lost 0, accepted 28062, crescita RSS max 14,9 MB, exit 0; raw `docs/benchmarks/5.0/raw/soak-preflight-2026-12-31/` (`failed-rc3/`, `passed-rc3b/`, `environment.txt`, `README.md`); copia VM spenta, VM originale intatta |
| §7.4.3 soak 7 giorni reali | **NOT COMPLETED** | Non avviato: richiede host sempre acceso per 604.800 s; il preflight 1 h non è un soak di 7 giorni e non autorizza PASS |
| §7.4.4 HA WSL (stesso kernel) | **PASS con limite** | Drill `scripts/tests/wsl_multihost_failover_drill.sh` sul tree corrente: exit 0, `passed=true`, PG/Redis Sentinel failover, 2 Brain ready, lost 0→0, restore check verdi; raw `docs/benchmarks/5.0/raw/ha-wsl-multihost-2026-12-31/`; due namespace sullo stesso kernel WSL2, non host indipendenti né K8s → gate HA/K8s **OPEN** |
| §7.4.4/5 altri input esterni | **OPEN** | Guest Windows nativo BLOCKED, `high_interaction`, escape/stress, firma/tag, corpus operatore, screen reader, review indipendente, E2E Aegis completa/Xorg, runner elevato MSI e OpenWrt restano aperti; **GA NOT REACHED** |

Il piano §7.4 resta valido; le voci 1 (gate locale + smoke) sono chiuse,
la 2 è chiusa solo per Debian, la 3 resta aperta sul solo soak 7 giorni (il
preflight 1 h è chiuso con PASS al secondo tentativo; il laptop host si è
sospeso dopo la fine del run) e la 4 sugli input esterni; la 5
(tag/pubblicazione) resta bloccata.

Aggiornamento 2027-01-01: registrata in
`SECURITY_REVIEW_KRAKEN_5.0.md` §11 la delta review delle modifiche
successive al 2026-12-30 (assessment ibrido e provider nativo). SK-26
(Medium, isolamento nativo non verificato se `runtime_observations` mancava
e `executed_in_web_process=true` accettato), SK-27 (Low, verdetto del
chiamante che sovrascriveva l'assessment normalizzato), SK-28 (Low, numeri
non finiti `NaN`/`±Infinity` interpretati come benign/max o causa di errore)
e SK-29 (Medium, statico `inconclusive` trattato come pulito e firma con
`alert=true` scartata come artifact-only) sono chiusi con test di regressione;
SK-30 (Low, timeout non finiti nel runtime QEMU/KVM e nel provider nativo)
è chiuso con 3 test di regressione (36 test mirati qemu/nativo passed).
72 test mirati assessment/CAPE passed e ruff pulito. I gate esterni elencati
sopra restano aperti e **GA NOT REACHED**.

## Aggiornamento verifiche di integrazione 2027-01-02

Branch `ci/5.0-dev-integration-20270101` (base `913a78b` + commit atomici 2027-01-02). Verifiche locali eseguite prima del push della PR:

- Brain completo **1519 passed, 5 skipped** (PostgreSQL 16 + Redis 7 disposable); `flake8` critical exit 0; `bandit -ll` exit 0; `pip-audit` exit 0; `replay_report.py --all` exit 0; contratto eBPF ALL PASS; `compileall` exit 0.
- Kraken completo **893 passed, 1 skipped**; `ruff` pulito; `pip-audit` senza vulnerabilità; `node --check` JS exit 0; sandbox isolation PASS.
- Agente Go: `go vet ./...` e `go test ./... -count=1` exit 0.
- Playwright reale completo **69 passed, 9 skipped, 0 failed** (1.7m), inclusi `soc-workbench` (3), `flow-filters` (2), `live-kraken-pages`, `live-network-coverage`; mirati 16 passed, 1 skipped. Skip solo env/condizione esistenti, nessun mock prodotto né `waitForTimeout`.
- Check statici Compose/packaging: `check_compose_limits.py`, `check_compose_overlays.py`, `release-bundle-selftest.py` exit 0; pytest packaging **26 passed**.

Limiti: build packaging locale non eseguita (toolchain packaging non completa nel PATH host); stack standalone Aegis/Kraken, Keycloak SSO reale, soak 7 giorni, guest Windows e firma/tag non eseguiti. Gli esiti CI della PR e i gate esterni restano da verificare; nessuna dichiarazione GA piena.
