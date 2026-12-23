# Release checklist — Aegis 5.0.0

Use this list for the final RC and the `v5.0.0` tag. A box is ticked only when
its command output is attached to the release record; an unticked box is an
open gate, not a reminder. Commands run from the repository root on a clean
checkout of the tagged commit.

## 0. Inputs that must exist before starting

- [ ] 5.0 signing profile is **free-only** (decided 2026-12-20): no paid
      Authenticode certificate is bought or required. The pilot chain uses
      cosign keyless (tag workflow), self-signed GPG (`SIGNING_MODE=self-signed`
      in `build-server-deb.sh`), self-signed server MSIs
      (`build-server-msi.ps1 -SelfSigned`, `mode=self-signed`, `.cer` shipped)
      and test-signed agent MSIs (`.cer` shipped). No `production-signing`
      secret is needed for the free pilot; trust is distributed internally via
      GPO/Intune (Root + Trusted Publishers). The operator PFX/GPG production
      path stays optional and outside 5.0; only if that paid path is chosen,
      run `python scripts/signing_preflight.py --profile all` and require exit 0.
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
      is used only if the release is explicitly pilot; a production release
      must omit `--allow-pilot` and pass positive verification.
- [ ] `docs/SECURITY_REVIEW_5.0.md` and
      `docs/SECURITY_REVIEW_KRAKEN_5.0.md` have no open Critical/High finding.

## 2. Packaging matrix (verify before the tag)

- [ ] `aegis`, `kraken`, `aegis-suite` packages are built from the same commit;
      the workflow emits `Commit: ${{ github.sha }}` in both platform jobs and
      in `PILOT_SIGNING.txt` / the release body.
- [ ] Windows: clean-host MSI install/uninstall passes on `windows-latest`
      (elevated upgrade needs an operator host; record `not executed` with the
      missing UAC host if no runner has the previous published 4.3.0 MSI).
      For a free pilot install, import the shipped `*-pilot-signing.cer` /
      `*-test-signing.cer` into `Cert:\LocalMachine\Root` and
      `Cert:\LocalMachine\TrustedPublisher` first (GPO/Intune on fleets).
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
- [ ] Confirm `PILOT_SIGNING.txt` is absent from a paid production release; a
      free pilot release must contain it and every package mode must say
      `self-signed`/`test`/`unsigned` (never relabelled `production`) with the
      pilot public key and `*-pilot-signing.cer` attached.
- [ ] Production Linux server debs come from `production_linux_server`; the
      release contains `aegis-release-signing-key.asc` and every `.deb` sidecar
      says `mode: production` (no self-signed `aegis-server-packages` deb or
      pilot key attached to a production release).

## 4. Post-publication verification (last gate before announcing)

- [ ] Download assets into a clean directory:
      `gh release download v5.0.0 --dir verify-v5`
- [ ] Run:
      `python scripts/verify_release_signatures.py --tag v5.0.0 --allow-pilot`
      for the free pilot (omit `--allow-pilot` only for a paid production
      release). It must check LF-only `SHA256SUMS.txt`, the cosign keyless
      bundle identity, package sidecars and modes, MSI timestamp, and GPG
      signatures for deb/rpm.
- [ ] Run:
      `python scripts/release-smoke.py verify-v5 --require-agent --require-image-sboms --allow-self-signed`
      for the free pilot (omit `--allow-self-signed` only for a paid production
      release).
- [ ] Run: `python scripts/release-bundle-selftest.py`
- [ ] Check the release page asset count against `docs/RELEASES.md`; every
      extra/missing asset is explained before announcement.
- [ ] Record the 20 consecutive green gate dispatches in `docs/RELEASES.md`.
- [ ] Write the final `CHANGELOG.md` and release notes with four explicit
      sections: proven, not proven, operator input required, not allowed.

## 5. Known inputs that cannot be supplied by the repository

- Paid production signing keys (P4, optional and outside 5.0): the paid
  Authenticode path is blocked without operator keys; the 5.0 free-only pilot
  does not need them and uses cosign keyless, self-signed GPG and self-signed
  pilot MSI certificates with internal trust.
- Elevated Windows host for the 4.3.0 → 5.0.0 MSI upgrade (P5).
- Second host / managed PostgreSQL+Redis for failover (P6).
- `pg_stat_statements` on the production database (P7).
- Real operator UEBA corpus with labels and SHA-256 (U4).
- Live pfSense/AWS endpoints, OpenWrt hardware, MDM tenant, and elevated
  Windows/Linux hosts for live policy/capture.
