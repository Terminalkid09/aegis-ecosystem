# Agent remote update security model (5.0)

Status: implemented on `dev` in commit `f9e1d36`; Linux package apply/boot-health/rollback is
exercised by `go test ./internal/update` (native Windows and Linux binary in a
disposable container). Real elevated Windows service replacement and reboot
on a physical/VM host remain **NOT TESTED** and are an open GA gate.

## 1. Trust boundary and authorization

- The Brain endpoint `POST /api/v1/deploy/update-command` requires the deploy
  operator permission like the other `/deploy` write routes and writes an
  audit entry for every push. It accepts only `unified` agents.
- The Brain chooses the artifact by the agent's recorded OS: `windows` ->
  `unified-<version>.zip`, `linux` -> `unified-<version>.tar.gz`; unknown OS
  is rejected (HTTP 400). `version` must be an explicit dotted version (for
  example `4.3.0`); `latest`, path characters and unknown platforms are
  rejected.
- The command carries a `delivery_id` (required by the agent) plus the
  Ed25519-signed manifest. The agent accepts commands only through its
  authenticated command channel (device token/mTLS, existing transport).
- A missing or unreadable pinned `AEGIS_MANIFEST_PUBKEY` fails closed: the
  agent rejects the command, advertises `update_apply=false`, and stages or
  replaces nothing.

## 2. Verification before staging

1. Verify the Ed25519 signature over the canonical manifest with the pinned
   public key (`VerifyManifest`); an HMAC fallback does not exist.
2. Require the artifact URL to stay on the configured Brain origin and under
   `/api/v1/deploy/artifacts/` (`AllowURL`); redirects or other origins are
   not followed as update sources.
3. Parse the artifact filename for the running platform and require its
   version to equal the command version.
4. Require the signed manifest to list the artifact filename with exactly the
   command SHA-256 (`ManifestCovers`).
5. Reject downgrade/replay (`CheckTargetAllowed`): target version must be
   greater than both the running `cfg.Version` and the highest successful
   version in the sealed update history, and neither the version nor the
   `delivery_id` may already appear in history or the active journal.
6. Require configured ETW/eBPF component paths that already exist on disk to
   resolve inside the agent install directory; an existing component elsewhere
   is rejected instead of being overwritten.
7. Download into a fresh temp file under the agent home, verify the SHA-256
   again, and extract with a strict allowlist; unknown entries, path
   traversal/absolute paths, symlinks, duplicates and oversized entries are
   rejected.

Allowed archive members:

- Windows `.zip`: `aegis-agent.exe`, `aegis-etw.exe`.
- Linux `.tar.gz`: `aegis-agent`, `aegis-collector`, `aegis_exec.bpf.o`.

## 3. Atomic apply, reboot and rollback

The staging directory and backup directory are created inside the install
directory (same filesystem) under private names. Before replacing any target
the agent seals a journal (HMAC-SHA256 with a key derived from the bound
`device.key`), records target/staged/backup SHA-256 values, and applies
components in order with the agent executable last. Replacement uses a
same-directory rename/MoveFileEx with replace-existing and write-through.

- **Linux**: `Apply` swaps files, leaves a sealed journal, and exits the
  process with `ErrRestartRequired`; systemd restarts the agent. On startup,
  `BootRecover` verifies the sealed journal, target and backup hashes. It
  increments the pre-health boot count; after two boots without a healthy
  acknowledgement it restores backups. After the first heartbeat the agent
  calls `MarkHealthy`, which checks that the running executable hash matches
  the staged target and that the running version equals the target version,
  updates the sealed history/watermark, removes backups and the journal, and
  acknowledges the delivery as `success`.
- **Windows**: `StageForHelper` writes the staged package, backups and sealed
  journal without touching live binaries. A copy of the current agent is
  started with the internal `--apply-update` flag; it waits for the previous
  process lock/PID to exit, verifies every staged/backup/target hash, swaps
  the files, starts the `AegisAgent` service, and waits for `RUNNING`. A
  failed start or a non-running service triggers rollback of the touched
  files and a restart attempt of the old service. Helper output is appended
  to `update-helper.log` in the agent home.
- **Crash recovery**: states in the sealed journal (staging, applying,
  applied/restarting) are handled at the next boot/helper startup. Backups
  survive until health is confirmed; a tampered target or staged file is
  rolled back and reported. A corrupt journal that fails the HMAC check is
  quarantined and never trusted as authorization.
- **Refusal**: every verification failure before download/staging returns an
  explicit error, writes a sealed `failed` status when the state key is
  available, and leaves the running installation untouched.

## 4. Operator-visible state

The agent reports capabilities `update_apply` (true only with a manifest
public key), `update_status` (`staged`/`applying`/`restarting`/`success`/
`failed`/`rolled_back`/`rollback_failed`), `update_version`, and a bounded
`update_error`. `update.status` and `update.history` are sealed with the
device-key HMAC; the journal is sealed as well. The Brain records the command
delivery and audit entry; acknowledgements use the existing `UPDATE_AGENT`
success/failure path.

## 5. Tests and evidence

- `go test ./internal/update -count=1` (Windows host, native): 13 tests cover
  manifest/signature binding, allowlist/traversal, downgrade/replay, atomic
  apply, boot recovery, tampered rollback, health attempt limit, wrong
  running version rollback, Windows helper staging/apply/cancel, interop
  canonical manifest, stage/seal and URL checks.
- The same test binary compiled with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64`
  and executed in a disposable `aegis-kraken:local` container passed all 13
  tests (exit 0).
- `go test ./internal/agent -run 'TestUpdateAgent' -count=1` passed,
  including fail-closed tests for missing manifest key and invalid manifest
  with no staging side effects.
- `go test ./...` for the whole `aegis-agent` module is recorded in the
  2026-12-28 ledger entry.

## 6. Residual limits (open until tested on real hosts)

- Real Windows service stop/replace/start and host reboot with an elevated
  service are **NOT TESTED**; the unit/integration tests exercise the helper
  contract and filesystem state transitions on Windows, not a live service
  control manager. A disposable elevated Windows VM/host is required.
- Real Linux systemd restart plus reboot on a fresh host is tested only via
  the apply/boot-recovery state machine and disposable file-tree runs, not on
  a real booted systemd host.
- Rollback covers only allowlisted files inside the install directory. If an
  operator configured a component outside that directory the update is
  rejected rather than rolled back.
- Local root/administrator or a stolen `device.key` can rewrite the install
  and sealed state; that is equivalent to host compromise and is outside this
  control. Wiping the agent home resets the local version watermark, so
  operators must keep the Brain audit trail and protect the agent home.
- The Brain must serve the exact signed artifact; key rotation/revocation of
  the manifest key is an operator PKI procedure (see OPERATIONS section 2).
