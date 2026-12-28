# Release checklist — Aegis 5.0.0

Use this list for the final RC and the `v5.0.0` tag. A box is ticked only when
its command output is attached to the release record; an unticked box is an
open gate, not a reminder. Commands run from the repository root on a clean
checkout of the tagged commit.
## 0. Inputs that must exist before starting

The approved product target is broad Aegis GA with **zero monetary spend**.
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
