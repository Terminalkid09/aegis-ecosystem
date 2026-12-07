# WS-P — Packaging, signing and workflows

Role: release engineer. Branch prefix `5.0/ws-p-`. Wave 3, one owner, no
parallelism. Highest release-blocking risk: a broken workflow costs a day and a
tag.

Owns: `.github/workflows/**`, `packaging/**`, `deploy/**`, `scripts/build-*.sh`,
`scripts/build-*.ps1`, `install.sh`, `install.ps1`.
Must not touch: application code, `docker-compose*.yml` (gatekeeper), package
names (C7).

---

## P1 — One commit, both packages

The MSI and the deb must be built from the same commit and the release must carry
that commit in `PILOT_SIGNING.txt` / the release notes. A release where the
Windows and Linux packages come from different trees is a support incident
waiting to happen.

Acceptance: the tag run records the same `GITHUB_SHA` in both packaging jobs and
in the release body.

## P2 — Signing: preflight in front of the build

Wave 0 added `scripts/signing_preflight.py`. Wire it as the first step of the
packaging and release jobs so it fails in seconds instead of after a twenty
minute build.

- Production path: Authenticode with timestamp, `signtool verify /pa`, GPG-signed
  deb verified with `gpg --verify`, cosign bundle matching `SHA256SUMS.txt`.
- Pilot path: explicitly labelled, never attached to a production release, and
  `PILOT_SIGNING.txt` lists the signing mode of every package.
- `scripts/verify_release_signatures.py --tag v5.0.0` runs against the published
  release and is the last gate before announcing. **It does not exist yet**:
  create it in this task, with a negative test on a deliberately corrupted
  `SHA256SUMS.txt`.

Acceptance: a tag run without operator secrets publishes a pilot release that
says pilot; one with secrets publishes packages that verify; a test-signed MSI is
never attached to a production release (existing rule, cover it with a test).

## P3 — Workflow hygiene

- Every action pinned by SHA, not by tag.
- No secret in a workflow that a fork PR can trigger.
- A red job is fixed at the cause; no retry loops, no `continue-on-error` on a
  gate.
- `e2e` stays in `needs` of release. Branch protection is not modified.

## P4 — Asset surface

Every published asset has one line in `docs/RELEASES.md` saying why it exists and
who consumes it. Removal candidates must be justified with the consumer, not with
aesthetics: `ak update --latest`, `--require-agent`, the install one-liners and
`release-smoke.py` are consumers.

Acceptance: `python scripts/release-bundle-selftest.py` and
`python scripts/release-smoke.py --require-agent` pass on the new asset set, and
the count is stated with the justification table.

## P5 — Clean-host lifecycle

CI already installs and uninstalls on fresh runners. Add what 5.0 changes:
a Kraken install with a scenario profile, a policy-engine smoke test that does a
dry-run only, and an upgrade from the previous published version.

The OpenWrt `ipk` also belongs here: `scripts/build-opkg.sh:21` builds
`GOARCH=amd64` only. Produce `x86_64` **and** `arm64` from the same commit and
record both binary sizes; `armv7` and `mipsle` build from the same commit and are
published only when a device exists to run them (G7, kill criterion 5). G7 owns
the runtime behaviour, you own the artefact; if only one architecture has a
device to run on, the others still build and the evidence says `not executed`.
The server package no longer contains `aegis-link` (decision 5): no jar, no unit,
no env block.

Acceptance: upgrade from 4.3.0 to 5.0.0 on both platforms leaves data in place
and the service healthy; the ipk set contains every architecture the plan's
matrix claims, and each one is either executed or marked `not executed` with the
missing device named. This needs the **published** 4.3.0 assets: if they are
not reachable, record `not executed` and name the missing artefact — do not
hand-build an old package and call it a 4.3.0 upgrade.

## P6 — Release checklist, executed not written

`docs/RELEASE_CHECKLIST_5.0.md`: the ordered list of what a human does, with the
command for each step and a box that is only ticked with its output attached.
Written before the tag, executed during it.

## P7 — One command to install, and an uninstall that leaves nothing

Decision 8 says "easy to deploy" is part of the promise, so it is a task with an
acceptance test rather than a README paragraph.

- **One artefact name per target**, frozen by C7: `msi` (Windows), `deb`
  (Linux), `ipk` (OpenWrt), each with its `sha256` and signature sidecar.
- **One command per platform**, non-interactive, idempotent: a second run
  upgrades and never creates a second enrolment or a second service.
- **Uninstall leaves nothing behind**: service, identity directory, spool and
  quarantine, scheduled task, and the `Aegis` firewall group (R8). It must not
  remove the operator's own rules, data or configuration.
- `-check` (G8) is the first thing the installer runs, so a missing capability is
  a clear message before anything is written to disk.
- A lifecycle selftest on a clean runner: install → `-check` → enrol → stop →
  upgrade → uninstall → assert the file list and the service list are empty.

Acceptance: the lifecycle selftest passes on fresh Windows and Linux runners;
on OpenWrt it is `not executed` unless a device is available; re-install keeps
the same agent id; uninstall on Windows leaves no `Aegis` firewall rule group.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh p`.

## Out of scope

MSIX, pre-login Windows service, a package repository, a macOS package (build
only, OQ5), and any rename of an existing package or asset.
