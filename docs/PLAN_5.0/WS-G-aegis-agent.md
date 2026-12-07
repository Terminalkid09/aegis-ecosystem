# WS-G — Aegis agent (Go)

Role: systems agent with Go experience. Branch prefix `5.0/ws-g-`. Wave 1.
Highest fleet-wide risk in the cycle: this binary runs on every monitored host.

Owns: `aegis-agent/**` except the sensor packages (WS-S) and except
`internal/{flow,capture,policyapply}/` (**WS-R**), plus
`internal/guard/{actions,commands,outbox,platform,spool}/`.

**Not yours since revision 2 (2026-11-26):** `internal/telemetry/`,
`internal/kernel/`, `internal/networkscan/`, `internal/event/`,
`internal/guard/{etw,fim,monitor,yara}/` and `aegis-ebpf/` belong to **WS-S**,
because the sensor work and the schema freeze are one job with one owner. The
old G4 (eBPF fail-safe) moved there with the code.

Must not touch: `aegis-brain/**` (WS-A/WS-DT), packaging scripts (WS-P), compose
files (gatekeeper), the sensor packages above (WS-S).

Read `docs/PLAN_5.0/CONTRACTS.md` — C5 (wire contract and the 10/min invariant)
and C8 (no secrets in `argv`) are the constraints that matter here.

---

## G1 — Retry that respects the server

Wave 0 landed the basic honouring of `Retry-After` / `X-RateLimit-Reset`. This
task closes the edges:

- Clock skew: if the server clock is ahead of the host, the computed wait must
  not become negative or infinite. Clamp to `[0, cap]` and log once.
- A 429 without headers falls back to exponential backoff with jitter, capped at
  a declared maximum.
- Persistent 401/403 fails fast — no retry storm against a Brain that will never
  accept the identity.
- The number of attempts is declared in the config, has a default, and appears
  in `-check` output.

Acceptance: 15 agents from one IP inside 60 s all enroll; none exceeds 2× the
suggested wait; a simulated clock skew of +30 s does not stall the agent.

Verify: `cd aegis-agent && go test ./...`; a recorded live run.

## G2 — Recovery after a hard kill

The MSI configures three restarts at 5 s; 4.3 documented recovery as planned.
This proves it and fixes what the proof finds.

- Windows: `Stop-Process -Force` equivalent, service back within 30 s, spooled
  batch delivered, agent id unchanged, no second enrollment row.
- Linux: `systemctl kill -s SIGKILL`, same assertions.
- A corrupt spool file is quarantined and never blocks the outbox. The
  quarantine path and the metric that counts it are named in the docs.
- The identity directory is reused, not re-enrolled — proven by the enrollment
  table, not by a log line.

Acceptance: both platforms pass the same three assertions; the evidence file
names the exact commands used.

Verify: `scripts/persistence_check.py --live-windows` and `--live-linux`;
`go test ./...`.

## G3 — Device secret must not travel in `argv`

Tracked as `AEGIS-SEC-011`. A token passed to `curl` on the command line is
readable from `/proc/<pid>/cmdline` and from the Windows command line of the
process, for as long as the process lives, by any local user who can read it.

- Token goes through a file with restrictive permissions, stdin, or an
  `Authorization` header built in-process - never a shell argument.
- One-liners that a human pastes must not echo the secret either.
- The MSI and deb already provision the token from a file: keep that path as the
  only supported one, and make the fallback loud.

Acceptance: on Linux, `ps aux` and `/proc/*/cmdline` show no secret during an
enrollment; on Windows the same via the process command line. Both demonstrated
in the evidence file.

Verify: `go test ./...` plus a manual transcript.

## G4 — Sensor mode in the heartbeat (boundary with WS-S)

The collector is WS-S's; the **value** it reports is theirs, the **payload that
carries it** is yours. The field is `sensor_mode`, closed set
`ebpf | fallback | etw | none`, defined in **C5** (wire contract) and not in C2:
it is not an event, and revision 1 filed it in the wrong contract.

- WS-S exposes the mode; you add `sensor_mode` to the heartbeat and send it on
  every beat, including the first one after a restart.
- A sensor that reports `none` is a distinct fleet state, not "healthy with zero
  events", and the Brain stores it so the fleet view can show it.
- The field's meaning goes to WS-D in your STATUS block; you do not edit
  `docs/**`.

Acceptance: an agent with a deliberately broken collector reports the degraded
mode in its heartbeat, and the Brain stores it.

Verify: `go test ./...` with a fake collector; the manual WSL run belongs to WS-S.

## G5 — Update path honesty

`ak update` and the agent's self-update resolve assets by name. Confirm the agent
never installs an unsigned or test-signed package from a pilot release, and that
a failed update leaves the previous binary running.

Acceptance: a simulated 404 and a simulated checksum mismatch both leave the old
binary in place and exit non-zero.

Verify: `go test ./...`; a manual run against a local file server.

## G6 — Host telemetry must survive a Brain outage

Measured on 2026-11-28, and this is the gap that matters for "the Brain PC is
off": `Run()` sends the snapshot with `sendTelemetry` → `PostJSON`, and on error
it only logs (`internal/agent/agent.go:255-258`). Every snapshot produced while
the Brain is unreachable is **lost**. Sensor and guard events are already fine —
they go through `guardOutbox` (bounded buffer + AES-GCM spool + replay,
`internal/guard/outbox`).

- Put the snapshot on that same path (one delivery path, one spool) or give it a
  second spool with identical semantics. **Do not invent a third mechanism.**
- Declare the cap in bytes and the behaviour at the cap: oldest dropped, counted,
  logged once per interval. No claim of "nothing is ever lost".
- The Brain must tolerate a replayed snapshot without creating a duplicate
  agent/host row; C5 stays at-least-once and nothing here introduces
exactly-once.
- Counters for spooled / replayed / dropped, named per C3.

Acceptance: with the Brain stopped, ten minutes of telemetry is spooled and
delivered after restart, in order; `stats.received - stats.sent == stats.dropped
+ stats.spooled`; RSS stays under the ceiling declared in G7's docs; a corrupt
spool file is quarantined and never blocks the outbox.

Verify: `cd aegis-agent && go test ./...` with a sender that fails; one live run
with the Brain container stopped, transcript in `docs/benchmarks/5.0/spool.md`.

## G7 — Router profile on OpenWrt: lab scope, with the same offline behaviour

Today `ProfileRouter` is `ModeSensor` with none of the endpoint capabilities
(`internal/config/config.go:56-64`) and `scripts/build-opkg.sh:21` builds
`GOARCH=amd64` only. Until revision 4 this task added no capability at all —
which was honest, and useless: a router agent reported CPU and uptime and could
not see transit traffic, because eBPF and auditd only observe local processes.
The flow source is **WS-R**'s (`internal/flow/`); this task makes the profile
honest, buildable, survivable, and wires that module into it.

- **Build**: static `CGO_ENABLED=0` for `arm64` and `x86_64`, binary size
  recorded; add `mipsle` only for a device that is actually available to test.
- **Storage**: identity and spool on the overlay filesystem with a declared write
  budget — a router flash is small and wears out. If the device has no writable
  persistent storage, the spool lives in RAM and **the loss on reboot is
documented**, not hidden.
- **Service**: procd respawn, start after network, no FIM/ETW/YARA/actions; when
  eBPF cannot load, `sensor_mode` reports `fallback` (G4/C5), which is a distinct
  fleet state and not "healthy with zero events".
- **Flows on the router**: the WS-R capture module is enabled here with the small
  table cap and the sampling rule declared in R0, and never beyond the device's
  storage watermark. A build without the module reports no flows in `-check`
  instead of pretending: the heartbeat carries the truth either way.
- **Offline**: the same G6 behaviour with the Brain unreachable, with a smaller
  declared cap appropriate to 128–256 MB of RAM.
- **Not production**: the docs say lab scope, and the evidence names the device
  model and the OpenWrt version. Kill criterion 5 applies.

Acceptance: on a real device the agent boots, enrolls, buffers while the Brain is
down and replays on reconnect, and emits flows for traffic that crosses it; RSS
and flash writes measured after 24 h. If no device is available, the builds and
the docs ship with `not executed on hardware` in
`docs/benchmarks/5.0/router.md`.

Verify: `go test ./...` plus the device transcript; `scripts/ws_check.sh g`.

## G8 — One binary, an honest cross-platform matrix

"Full cross-platform" is only true if it is enumerated. This task makes the
matrix in the master plan real rather than aspirational.

- One build from one commit: linux amd64/arm64/armv7/mipsle, windows amd64,
  darwin amd64/arm64. `CGO_ENABLED=0`, no cgo, no external library.
- `-check` prints OS, arch, profile and **which capabilities are on**:
  `flows: conntrack | af_packet | etw | none` and
  `enforcement: nftables | advfirewall | none`. A capability that is missing is
  printed as missing, never omitted.
- Every OS-specific call sits behind a build tag; nothing OS-specific in the
  shared path; `go vet` on every target, not only on the host.
- macOS is **build-only** (OQ5): it compiles, `-check` says no flows and no
  enforcement, and nothing pretends otherwise. A supported macOS endpoint needs
  notarization and an Apple identity and is not this task.
- Install and uninstall: the service registers and deregisters; uninstall leaves
  no spool, no identity, no rule group (R8) and no scheduled task behind.

Acceptance: the CI matrix builds every target from one commit; `-check` on each
names exactly the capabilities the master plan's matrix claims; a Windows
uninstall leaves no service, no identity and no `Aegis` firewall group.

Verify: the packaging/CI matrix job, `go test ./...`, `scripts/ws_check.sh g`.

## Report

Append one block per task to `docs/PLAN_5.0/STATUS.md`, then run
`scripts/ws_check.sh g` (it excludes the WS-S packages on purpose, so a red there
is yours and not theirs) and copy the real exit status.

## Out of scope

New collectors beyond the WS-S inventory, anything in the WS-S packages, and
`internal/{flow,capture,policyapply}/` (**WS-R**'s). Restoring the legacy agents
(WS-L deletes them in this same wave), the Windows pre-login service question,
any change to the enrollment rate limit, and renaming the `internal/guard/`
packages — that rename touches WS-S's imports in the same wave and buys nothing
but churn.
