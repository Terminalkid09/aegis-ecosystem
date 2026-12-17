# WS-H — Decoy files and read detection: design and evidence

Date: 2026-12-16, live gap closure 2026-12-17
Branch: `5.0/ws-h-honeytoken` (stacked on WS-N `5.0/ws-n-network`); gap closure `5.0/ws-h-gaps`

This file records what WS-H implements, what was measured on real operating
systems, and what remains a named gap. Only rows labelled **measured** below
were executed; no unexecuted check is written as a pass.

## 1. Design

### 1.1 Registry and lifecycle (H1)

Tables in migration `0029_honeytoken.py` (down revision `0028`, WS-N):

- `honeytoken_files`: `canary_id` (PK), `agent_id`, `path`, `kind`
  (`password_file | ssh_key | aws_creds | browser_export`), `sha256`,
  `content`, `decoy_username`, `created_at`, `updated_at`, `state`
  (`active | lost | retired`), `mechanism`. Unique `(agent_id, path)`.
- `honeytoken_incidents`: one row per observed access or scanner annotation,
  linked to `alert_id`, with the stored containment `proposal`, `severity`,
  `scanner`, `containment_status`, `containment_attempted`, `policy_rule_id`.

Invariants enforced in `app/services/honeytoken/service.py`:

- a `canary_id` belongs to exactly one host (`HoneytokenFile.agent_id` check on
  every event; a foreign canary is refused and counted);
- a retired row is kept and its id is never re-issued; generation is
  idempotent by `(agent_id, path)`;
- content is plain text, carries `# canary_id: <id>`, uses `.invalid` domains
  only and has no valid credential syntax (`BEGIN AEGIS DECOY KEY`, fake
  `AKIADECOY...` access key id).

API under `/api/v1/honeytoken` (`app/api/v1/honeytoken.py`):

| method | path | role | purpose |
|---|---|---|---|
| GET | `/files` | user | list registry rows (filters `agent_id`, `state`) |
| POST | `/agents/{id}/generate` | admin/analyst | create fixed decoy set for host (`profile`: `windows` or `linux`) |
| POST | `/agents/{id}/distribute` | admin/analyst | queue C5 `DECOY_INSTALL` with content + sha256 |
| POST | `/agents/{id}/inventory` | admin/analyst | queue C5 `DECOY_INVENTORY` |
| POST | `/agents/{id}/inventory/report` | admin/analyst | synchronous inventory reconciliation |
| POST | `/files/{canary_id}/retire` | admin/analyst | mark `retired`, queue `DECOY_REMOVE` |
| GET | `/incidents` | user | list incidents/annotations/proposals |
| POST | `/incidents/{id}/contain` | admin/analyst | apply the stored C11 proposal once |

### 1.2 Generated sets (H2)

Five entries per host, fixed paths and kinds:

- Windows: `%USERPROFILE%\Desktop\passwords.txt`,
  `%USERPROFILE%\Documents\credenziali_vpn.txt`,
  `%USERPROFILE%\Documents\id_rsa.bak`,
  `%USERPROFILE%\.aws\credentials`,
  `%USERPROFILE%\Downloads\GAuth-backup-codes.txt`.
- Linux: `~/Desktop/passwords.txt`, `~/Documents/credenziali_vpn.txt`,
  `~/.ssh/id_rsa.bak`, `~/.aws/credentials`,
  `~/Downloads/GAuth-backup-codes.txt`.

The agent expands `%USERPROFILE%`/`~` itself, refuses paths outside the fixed
roots (`Desktop`, `Documents`, `Downloads`, `OneDrive`, `.aws`, `.ssh`),
refuses traversal, non-text content, missing marker, sha mismatch, disallowed
extensions, and refuses to overwrite or delete any file that does not contain
the exact canary marker of that entry.

### 1.3 Read detection (H3)

Agent package `internal/guard/honeytoken/`:

- **Linux — `open-inotify`**: `inotify` `IN_OPEN` watch on the parent directory
  of every installed decoy, filtering the watched filename. The reading process
  is attributed by scanning `/proc/<pid>/fd` for an open descriptor on the
  decoy path (skipping the agent PID); if no process holds the file at scan
  time the event names `unknown`, never a guess. Self-opens from
  install/inventory/remove are suppressed for 250 ms.
- **Windows — `audit-4663`**: the agent enables `SeSecurityPrivilege`, sets a
  SACL `S:(AU;SA;0x1;;;WD)` (Everyone, success, read data) on each decoy via
  `SetNamedSecurityInfo`, and polls Security `4663` events with
  `wevtutil qe Security /q:*[System[(EventID=4663)]] /rd:true /f:xml /c:200`.
  `ObjectName` (including `\Device\HarddiskVolumeN` prefixes) is matched to
  the watched path and `ProcessName` is reported. The capability check asks
  `auditpol /get /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /r`:
  the agent claims `audit-4663` only when File System success auditing is
  actually on and the SACL could be set; otherwise it reports `none`.
- **Other OS — `none`**: honest fallback; no watcher, no event.
- Capability is reported on the heartbeat as `capabilities["honeytoken"]`
  with one of `audit-4663 | etw-file | open-inotify | none`, persisted by the
  Brain heartbeat handler and updated by `DECOY_*` ACKs.

### 1.4 Decision, alert, proposal, containment (H4/H5)

`process_telemetry` routes `DECOY_ACCESS` to
`handle_decoy_access_event` before alerts/notifications:

1. Unknown or foreign `canary_id`: refused, no Alert, counter
   `aegis_honeytoken_unknown_canary_total`.
2. Scanner process (config `HONEYTOKEN_SCANNER_PROCESSES`, default
   `msmpeng.exe,searchindexer.exe,backup-agent,veeamagent.exe`): stored as an
   annotation incident (`scanner=true`, `severity=INFO`,
   `containment_status=annotation`, no Alert/proposal), counter
   `aegis_honeytoken_scanner_annotations_total`.
3. Real hit: one `Alert` (`event_type=DECOY_ACCESS`, `HIGH`; `CRITICAL` when
   a `SiemEvent` with `signature_id=4625`, the decoy username and the same
   hostname exists within `HONEYTOKEN_LOGON_WINDOW_S=300`; MITRE TA0006 /
   T1552) and one incident with a pre-built C11 proposal:
   - rule: `action=block`, `selector=ip`, `value=<agent ip>`,
     `match={"src_cidr":"<ip>/32"}`, `ttl_s=HONEYTOKEN_CONTAIN_TTL_S` (600),
     `scope=egress` (Linux) or `ingress` (Windows), `provider=aegis_agent`,
     `target_type=agent`, `target=<agent id>`,
     `reason="honeytoken containment canary_id=<id>"`;
   - literal dry-run from `AegisAgentProvider.dry_run` (C11 `POLICY_APPLY`
     envelope plus per-device command/script);
   - exact effect string, rollback route and token assigned on apply.
   Containment never kills a process, deletes a file or shuts a host down.
4. Auto-apply only when `HONEYTOKEN_AUTO_CONTAIN=true`; budget
   `HONEYTOKEN_CONTAIN_BUDGET_PER_HOUR=3` per agent per hour. Beyond the budget
   the hit still alerts and the incident is `budget_exceeded`; counter
   `aegis_honeytoken_budget_exceeded_total`. Containment calls WS-N
   `policy_service.create_rule` → `approve_rule` → `apply_rule` with actor
   `honeytoken:<canary_id>`; it never touches the host directly. Operator
   `POST /incidents/{id}/contain` applies the same proposal once.

Metrics used: `aegis_honeytoken_unknown_canary_total`,
`aegis_honeytoken_incidents_total{severity}`,
`aegis_honeytoken_scanner_annotations_total`,
`aegis_honeytoken_budget_exceeded_total`,
`aegis_honeytoken_containment_total{result}`.

### 1.5 Wire additions

- Agent `event.Event` already had the four frozen `DECOY_ACCESS` fields from
  schema v2 (`canary_id`, `decoy_path`, `access_mechanism`, `access_process`);
  Brain `EventSchema` now declares the same four optional fields.
- `transport.Command` gains `decoys: []DecoyFile` (C5 additive wire field) for
  `DECOY_INSTALL`, `DECOY_REMOVE`, `DECOY_INVENTORY`.
- `DECOY_*` ACKs carry JSON in `details`:
  `{"mechanism": "...", "installed"|"removed"|"inventory": [...], ...}`;
  inventory entries (`canary_id`, `path`, `present`, `sha256`, `state`,
  `error`) reconcile the registry through `telemetry/commands/ack`.
  `DECOY_INSTALL` re-marks installed rows `active` and stores the reported
  mechanism; `DECOY_INVENTORY` marks missing or hash-mismatched files `lost`.

## 2. Evidence

### 2.1 Brain tests (Postgres + Redis in the compose `aegis-brain` image)

Command (same container recipe used by WS-N):

```
docker compose -p aegis run --rm --no-deps -e DEBUG=true \
  -e ALLOW_OPEN_REGISTRATION=true -e PROMETHEUS_MULTIPROC_DIR=/tmp/prom \
  -v "<repo>:/repo" --entrypoint sh aegis-brain -lc \
  'mkdir -p /tmp/prom && cd /repo/aegis-brain && python -m pytest \
   tests/test_honeytoken_registry.py tests/test_honeytoken_events.py -q'
```

Result: **8 passed** (2026-12-16).

`tests/test_honeytoken_registry.py` (2 tests):

- fixed window/linux set, distinct ids/paths, `.invalid` domains, canary
  marker, sha256 match, decoy usernames, no OpenSSH private key header, no real
  AWS key; idempotent second generate; bad profile 422; unknown agent 404;
  analyst/admin-only generate (403 for user role);
- `DECOY_INSTALL` queued with content+sha256 (5 decoys), retire queues
  `DECOY_REMOVE` without content, retired id not re-issued on regenerate,
  `DECOY_INVENTORY` ACK marks the omitted file `lost` and records mechanism,
  heartbeat persists `capabilities["honeytoken"]`.

`tests/test_honeytoken_events.py` (6 tests):

- known hit → 1 Alert `HIGH` with evidence (host, canary, path, process,
  mechanism, `scanner=false`), 1 incident with applyable C11 proposal, literal
  dry-run containing `POLICY_APPLY`, normalized `src_cidr=/32`, effect and
  TTL; event→alert→proposal elapsed time asserted `< 10 s`; unknown canary
  produces no Alert and increments the counter;
- foreign canary from another agent is refused;
- `MsMpEng.exe` read creates an `INFO` annotation incident without Alert or
  proposal;
- `SiemEvent` 4625 with the decoy username on the same host escalates the
  next hit to `CRITICAL` (`logon_attempt=true`);
- 20 synthetic hits with auto-containment on and budget 3: exactly **3**
  `PolicyRule` rows (`block`, `aegis_agent`, TTL 180, actor
  `honeytoken:<canary>`), 3 queued `POLICY_APPLY` commands, 20 Alerts,
  incidents = 3 `queued` + 17 `budget_exceeded`, budget metric exposed;
- manual contain applies the proposal once, stores `policy_rule_id` and
  rollback route, queues one `POLICY_APPLY`, second call 422.

### 2.2 Go tests (offline)

```
cd aegis-agent
go vet ./internal/guard/honeytoken/... ./internal/agent/...
go test ./internal/guard/honeytoken/... ./internal/agent/...
GOOS=linux go build ./internal/guard/honeytoken ./internal/agent
GOOS=darwin go build ./internal/guard/honeytoken
```

Result: **ok** both packages (2026-12-16); `go vet` clean; Linux/Darwin
cross-builds succeed. Tests cover install/idempotency, inventory
present/missing, remove-only-decoy, refusal to overwrite/delete an operator
file, path traversal/outside roots/extension/sha/marker rejections, read does
not modify the bait, 4663 XML parsing (wrapped and concatenated roots),
device-path matching, honest `none` when File System auditing is off, agent
`DECOY_*` command handling and JSON ACKs.

### 2.3 Windows and Linux live read detection (H3)

Cross-compiled Linux test binary run on a real Linux kernel (WSL2):

```
GOOS=linux GOARCH=amd64 go test -c ./internal/guard/honeytoken -o /tmp/ht.test
wsl.exe -d Ubuntu -- bash -lc 'cp /mnt/c/.../ht.test /tmp/ht.test && chmod +x /tmp/ht.test && /tmp/ht.test -test.v -test.run TestLinuxInotifyRealRead'
```

Observed output (Ubuntu 24.04.3 LTS, `Linux 6.6.87.2-microsoft-standard-WSL2`):

```
LIVE_LINUX_INOTIFY PASS mechanism=open-inotify canary=canary_linux_1 process=ht.test path=/tmp/TestLinuxInotifyRealRead3367906978/001/Desktop/passwords.txt
--- PASS: TestLinuxInotifyRealRead (1.61s)
```

The child process opened the installed decoy once and held it open; the
parent received exactly one event (an extra 300 ms wait found none), with the
reader's process name, and the decoy content was unchanged.

Windows live test (elevated PowerShell via UAC with operator approval; File
System success auditing was `Nessun controllo` before the run, enabled for the
test and restored to `Nessun controllo` afterwards):

```
go test -c ./internal/guard/honeytoken -o honeytoken_win.test.exe
# elevated: AEGIS_HONEYTOKEN_LIVE=1 AEGIS_HONEYTOKEN_DEBUG=1 \
#   honeytoken_win.test.exe -test.v -test.run TestLiveWindows4663
```

Observed output:

```
TEST_EXIT=0
LIVE_WINDOWS_4663 PASS mechanism=audit-4663 canary=canary_win_live process=honeytoken_win.test.exe path=C:\Users\ilysm\AppData\Local\Temp\TestLiveWindows4663567870227\001\Desktop\passwords.txt
--- PASS: TestLiveWindows4663 (3.08s)
AUDIT_RESTORED=true
AFTER_AUDITPOL: ... File system ... Nessun controllo
```

A real Security `4663` event for the temp decoy was read, named the reading
test process, and matched the canary; the SACL was set by the agent code and
the audit policy was returned to its original state. Non-elevated / policy-off
is covered by `TestMechanismNoneWhenPolicyOff` (`mechanism == "none"`).

| OS | mechanism | claimed | measured | result | note |
|---|---|---|---|---|---|
| Linux (WSL2 Ubuntu 24.04, kernel 6.6.87.2) | `open-inotify` | yes | yes | PASS | real inotify read, one event, process attributed from `/proc/<pid>/fd`, file unchanged |
| Windows (host, elevated) | `audit-4663` | yes | yes | PASS | real Security 4663, SACL set by agent, process named, audit policy restored |
| Windows | `etw-file` | no | no | not implemented | code-level evaluation only: existing `guard/etw` consumes PROCESS/CONNECTION, not Kernel-File reads; adding it means touching WS-S-owned files or a second ETW session — named gap |
| any | `none` | fallback | yes (Windows policy off) | PASS | `TestMechanismNoneWhenPolicyOff`; Linux inotify init failure falls back to the same detector; no event is invented |
| Linux | `fanotify` `FAN_ACCESS` | no | no | not implemented | optional brief item; attribution is via `/proc/*/fd`; named gap |

### 2.4 Gaps and deviations (updated 2026-12-17)

Resolved in the `5.0/ws-h-gaps` follow-up:

- **Windows Search index exclusion (H2)**: on Windows the elevated agent writes
  each decoy path as a `REG_SZ` value (name = path, data = path) under
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search\PreventIndexingCertainPaths`
  (`indexer_windows.go`, the Search.admx policy key). Remove and uninstall
  cleanup delete the value for that path. The registry helper is covered by
  `TestWindowsSearchIndexerExclusion` against a temporary `HKCU` key; the live
  `HKLM` write requires an elevated agent run and was not separately executed
  in this pass.
- **FIM watchlist exclusion (H5)**: `fim.Monitor.SetExclude` is wired to
  `honeytoken.Manager.IsDecoyPath`; decoy paths never enter the FIM baseline and
  emit no `FILE_MODIFIED` events. Test `TestFIMExcludesDecoyPath` passed
  (`go test ./internal/guard/fim`: ok).
- **Uninstall cleanup (H5)**: the manager persists a manifest at
  `<identity dir>/honeytokens.json`; `aegis-agent -cleanup-decoys -home <dir>`
  removes only files whose content still carries the matching canary marker,
  deletes their Windows Search exclusions, and keeps/rewrites any non-decoy
  entry. Live Windows binary run on a temp manifest: removed=1, kept=1,
  non-decoy file untouched, manifest retained only the kept entry. Hooks:
  `deploy/mdm/Uninstall-Aegis.ps1` (before `msiexec /x`), MSI custom action
  `CleanupDecoys` before `RemoveFiles` (skipped on major upgrade), and the
  Debian `prerm`. The MSI builds with WiX 5.0.2 (`scripts/build-msi.ps1`,
  unsigned local build); a full clean-host MSI uninstall with a decoy present
  was not executed in this pass.
- **Live H4 path**: see §2.5. The Brain now stores the enroll/report source IP
  on the agent so the C11 containment proposal is applyable on a real host.

Still open and not hidden:

- **ETW mechanism B** was not implemented or measured; only mechanism A
  (`audit-4663`) is claimed on Windows. Choosing A over B is based on A's live
  pass plus code-level inspection of `guard/etw`, not a volume benchmark.
- **Windows Search HKLM live write** and **full MSI uninstall runtime** are not
  separately measured; the helper test (HKCU) and local cleanup CLI test pass.
- **Incident status after external rollback**: in the live run the policy rule
  moved to `rolled_back` and the device row to `expired`, while the honeytoken
  incident kept `containment_status=queued`; it is not auto-updated by the
  policy rollback path.
- **Residual policy device status**: the rollback ACK detail reported
  `state=pending`; the rule reached `rolled_back` and the nft rule was removed,
  but the device row shows `expired` (same evidence §2.5).

### 2.5 Live H4/H5 gap closure (2026-12-17)

Setup: Brain compose image rebuilt from `5.0/ws-h-gaps` with
`HONEYTOKEN_AUTO_CONTAIN=true` (`docker compose -p aegis up -d aegis-brain`);
disposable privileged container `aegis-h4b-linux` (Ubuntu 24.04, agent built
from the branch, profile `endpoint`, `-home /home/aegis`, hostname
`h4b-linux-lab`, agent_id `78621ece-b259-46fe-aedd-f3e06d8b7a02`, IP
`172.21.0.10`).

1. `POST /api/v1/honeytoken/agents/{id}/generate` (profile `linux`) created 5
   decoys; `distribute` queued `DECOY_INSTALL`; `/root/Desktop/passwords.txt`
   appeared in the container; `/home/aegis/honeytokens.json` listed the 5
   entries.
2. A reader `bash -c 'exec 3< /root/Desktop/passwords.txt; sleep 2'` opened
   the decoy and held the descriptor. Measuring from `docker exec` start to
   the incident visible via `GET /api/v1/honeytoken/incidents` (100 ms poll):
   **0.263 s** (< 10 s acceptance). Incident id 3: canary
   `canary_b9fadc63272a53b4`, severity `HIGH`, `access_mechanism=open-inotify`,
   `access_process=sleep` (the bash child holding the inherited descriptor),
   `decoy_path=/root/Desktop/passwords.txt`, `scanner=false`.
3. Alert id 4078 (`event_type=DECOY_ACCESS`, severity `HIGH`) evidence JSON:
   `hostname=h4b-linux-lab`, `canary_id=canary_b9fadc63272a53b4`,
   `decoy_path=/root/Desktop/passwords.txt`, `access_mechanism=open-inotify`,
   `access_process=sleep`, `scanner=false`.
4. Proposal: `applyable=true`, `host_ip=172.21.0.10`, rule `action=block`,
   `selector=ip`, `value=172.21.0.10`, `match.src_cidr=172.21.0.10/32`,
   `ttl_s=600`, `scope=egress`, `provider=aegis_agent`, `target_type=agent`,
   `target=78621ece-b259-46fe-aedd-f3e06d8b7a02`; literal dry-run printed the
   C11 `POLICY_APPLY` envelope and the exact `nft` script.
5. Auto-containment applied exactly one rule for the incident:
   `pol_c7e1753be8014743b15d` state `applied`, device hash
   `384075c3df8277b6160818099ff7c0d6`; `nft -a list table inet aegis` showed
   `ip saddr 172.21.0.10 counter packets 0 bytes 0 drop comment
   "pol_c7e1753be8014743b15d"`. A subsequent `sha256sum` integrity read created
   a second hit (incident id 4, process `unknown`) and its own auto rule
   `pol_5a7c350f643940f69b7c` (hash `cf567a36317dbec0a78565aadfe8b6e5`); both
   rules were rolled back by policy id (`rolled_back`, rollback ACK detail
   `state=applied ... deleted handle 2/4`), the nft chain went back to empty
   policy accept, and the decoy hash matched the registry value.
6. `POST /api/v1/honeytoken/files/{canary}/retire` for all 5 rows returned
   `retired` and all decoy files were gone from the container after the
   `DECOY_REMOVE` ACK.

The live run used `h4b-linux-lab` because the first agent (`h4-linux-lab`) had
its paths retired by a previous attempt and generation is idempotent by
`(agent_id, path)`; a retired path is not re-issued. The second hit also
confirmed the per-agent hourly budget counts containment attempts (2 of 3 used
in this run).
