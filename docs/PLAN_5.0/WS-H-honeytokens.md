# WS-H — Decoy credentials and bait files

Role: systems agent, Go and Python, comfortable with Windows object auditing and
`fsnotify`/`inotify` limits. Branch prefix `5.0/ws-h-`. Wave 2, **after** WS-N's
device provider (N7/N8) and WS-R's applier (R7/R8) exist — your containment is
their wire, not a second implementation. Decision 9 is the scope; read it before
the first line, and read `CONTRACTS.md` C2, C1 and C11.

Owns:

- `aegis-agent/internal/guard/honeytoken/` (new)
- `aegis-brain/app/services/honeytoken/**`, `app/api/v1/honeytoken.py`,
  `app/models/honeytoken*.py` (all new)

Must not touch: `internal/guard/{etw,fim,monitor,yara}/` (WS-S — you consume FIM's
watch primitive, you do not fork it); `internal/{flow,capture,policyapply}/`
(WS-R); `app/services/policy/**`, `app/api/v1/policy.py` (WS-N — you call their
provider); `frontend/**` (WS-U — you supply the API, they build the tile);
`app/main.py` and `app/api/v1/router.py` (gatekeeper's registration line).

---

## H1 — The registry is the product, the file is the artefact

Brain-side `honeytoken_files` table and its lifecycle, before any agent work:
`canary_id`, `agent_id`, `path`, `kind` (`password_file | ssh_key | aws_creds |
browser_export`), `sha256`, `created_at`, `state` (`active | retired | lost`),
`mechanism` (what the host reports it can see). Two invariants asserted by tests:

- A `canary_id` never appears on two hosts, and a retired decoy is never
  re-issued with the same id.
- The content contains no real credential and no real domain, and the file is
  plain text or PDF — never a macro-bearing document.

Acceptance: generating a set for a host produces rows with distinct ids and
hashes; a second call for the same host is idempotent by `(agent_id, path)`;
deleting the file out of band marks it `lost` on the next inventory.

## H2 — Generation that a human would actually click

The bait has to be plausible where a human or a stealer looks: `Desktop`,
`Documents`, `Downloads`, OneDrive folders on Windows; `/home/*/Desktop`,
`/home/*/Documents`, `/root`, `/srv/share` on Linux. Names and formats that
match the platform (`passwords.txt`, `credenziali_vpn.txt`, `vpn-2026.txt`,
`GAuth-backup-codes.txt`, `id_rsa.bak`, `.aws/credentials`).

- Content style is a short credential list with fake hosts, a `canary_id`
  comment line, and no valid syntax that a real tool would accept.
- Windows Search indexing is excluded for these paths and the exclusion is
  written into `docs/OPERATIONS.md` via WS-D — a decoy the indexer reads is a
  false positive generator.
- The distribution command travels on the existing authenticated channel (C5)
  and is idempotent by `(canary_id, path)`.

Acceptance: an enrolled Windows host and an enrolled Linux host each receive
their set under the operator's chosen profile, the files survive a reboot, and
re-running the command changes nothing.

## H3 — Read detection, and an honest `none`

This is the hard part and the brief does not pretend otherwise. `inotify` and
`ReadDirectoryChangesW` do not report reads.

- Windows, mechanism A: audit SACL on each bait file producing Security `4663`
  with `ReadData`. The installer sets the SACL; the host reports whether the
  Object Access policy is actually on, not merely whether the SACL exists.
- Windows, mechanism B: ETW `Microsoft-Windows-Kernel-File` read events, to be
  evaluated against A on a real machine and picked on evidence — file path,
  process id and volume of events. A CoInitialize-free path via the existing
  `guard/etw` helper is preferred over a second ETW session.
- Linux: `inotify` `IN_OPEN` per file **plus** attribution from process
  telemetry; where `fanotify` is available and permitted, `FAN_ACCESS` with the
  pid. Attribution that cannot be resolved is emitted as `unknown`, never
  guessed.
- The capability is reported per host as `audit-4663 | etw-file | open-inotify |
  none` on the heartbeat, and `none` is a fleet state the UI can show (WS-U).

Acceptance: on a real Windows and a real Linux host, opening the bait with a
scripted reader produces exactly one `DECOY_ACCESS` event naming the reading
process; a host with the audit policy off reports `none` and produces no event —
and that is a pass, not a failure hidden behind an empty stream.

## H4 — One event, one alert, one proposal

- `DECOY_ACCESS` is the kind reserved in C2 (S7). Fields: `canary_id`,
  `decoy_path`, `access_mechanism`, `access_process`, `access_user`; the brain
  joins them to the registry and refuses an event whose `canary_id` is unknown
  (counted, not dropped silently).
- Severity: `high` by default, `critical` when the same host reports a logon
  attempt (Security `4625`) with the decoy username within the window — the read
  alone is a tripwire, the attempt is intent.
- Declared scanners (`MsMpEng.exe`, `SearchIndexer.exe`, backup agents from
  config) annotate the alert `scanner=true` and do not page anyone. A test proves
  a full Defender-style scan of the bait directory produces annotations, not
  incidents.
- The response is a **proposal**: a pre-built C11 containment request (block the
  host's egress or the peer, TTL, rollback token) shown with its exact effect.
  Automatic application only when an operator policy enabled it, and then
  through WS-N's provider with the audit entry naming the decoy.

Acceptance: end-to-end on the lab compose, read → event → alert → proposal in
under 10 s, with the alert's JSON naming host, `canary_id`, process and
mechanism; with automatic containment enabled, exactly one rule is applied,
and it is removable by policy id.

## H5 — The bait must not become the attack

- Isolation is network-only. No process kill, no file deletion, no shutdown: a
  decoy that destroys evidence is worse than no decoy.
- Bounded response: one host per hit, and a per-hour alarm budget after which
  further hits alert without containing, with a metric that says so. This is the
  defence against an attacker deliberately tripping baits.
- Bait files are excluded from FIM hashing churn (S's baseline stays stable) and
  from the agent's own update/cleanup paths: `ak uninstall` must remove them and
  the registry rows are marked `retired`, never silently forgotten.

Acceptance: a burst of 20 synthetic hits applies at most the budgeted number of
rules and the metric counts the rest; uninstall leaves no decoy file behind; a
hit does not delete, rename or modify the bait.

## H6 — Evidence and the honest number

`docs/benchmarks/5.0/honeytoken-mechanisms.md` (WS-Q's directory, this one file is
yours): per OS and per mechanism, whether a read is visible, the event volume at
idle and under a scan, the measured latency from read to alert, and what the
mechanism structurally cannot see (renames, network shares, encrypted reads, a
process opening the file through a mapped section). A mechanism that works on
one OS and not the other is a row, not a footnote.

Acceptance: the table has a measured row for every mechanism you claim, and
`none` rows say why.

## Verify

`scripts/ws_check.sh h` — `go vet` and `go test` on
`internal/guard/honeytoken/`, `pytest` on the brain modules and the API, plus a
static check that `DECOY_ACCESS` is in `docs/EVENT_SCHEMA_V2.md`. A missing
toolchain is SKIP, never ok.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md` with the real exit status, plus
one block stating which mechanism each OS ended up using and the evidence file
that proves it.

## Out of scope

A minifilter or any kernel driver; bait in network shares outside the agent's
configured list; canary URLs, DNS beacons and document beacons (Kraken's, not
this stream); automatic credential disabling in AD; and any claim that a decoy
replaces credential-theft detection.
