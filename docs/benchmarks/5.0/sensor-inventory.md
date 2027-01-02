# Sensor inventory — 5.0 (WS-S S1)

Measured on 2026-12-12 from branch `5.0/ws-s-schema` at `67e77e3`, before any
WS-S code change. **Historical label:** `67e77e3` and the 2026-12-12 numbers
below are the S1 historical baseline, not the current checkout; the current
2026-12-29 flow/agent E2E evidence is in §12.12 and `flow-capture.md`.
Every number below comes from a run on the two hosts in §1.2, not from a
previous document. Where a collector could not be exercised, the row says
**not measured** and names the reason.

Scope: the eight packages owned by WS-S — `internal/telemetry`, `internal/kernel`,
`internal/networkscan`, `internal/event`, `internal/guard/{etw,fim,monitor,yara}`.
The S1 baseline covered 22 non-test `.go` files. The helper files added by S2
are listed in §2.7; all 30 non-test files in these packages now appear in a
table (coverage checked 2026-12-25).

## 1. Method

### 1.1 Harness

A temporary Go command (`aegis-agent/cmd/ws-s-inventory`, removed before the
commit) called the collectors directly, with the same constructors and
emitters the agent uses. It wrote compact JSON to the temp directory and
measured the JSON length in bytes (UTF-8, no trailing newline or framing).
The eBPF path was exercised with the shipped `aegis-ebpf/aegis-collector` and
`aegis_exec.bpf.o`; the ETW helper was built from `aegis-ebpf/aegis_etw.c`
with MinGW 16.2 (`gcc -O2 -Wall ... -ladvapi32 -ltdh -lws2_32`).

- `idle` = the host with no scripted workload, only its background churn.
- `burst` = 50 no-op processes started by the harness (Linux `/bin/true` and a
  tiny Go binary; Windows `ws-s-noop.exe` and a 20 KB C no-op).
- `bytes/event` is the whole emitted object (`event.Event` or the report map),
  not the payload-only fragment.
- A rate written as `N/min` is measured over the stated window; a fixed cadence
  is quoted from the code and marked as such.

### 1.2 Hosts

| Host | Details |
|---|---|
| Windows | Windows 11 Home 10.0.26300, Intel Core Ultra 9 285H (16 cores), 31.5 GiB RAM, Go 1.27.4 windows/amd64. Shell runs with a filtered administrator token (Administrators group deny-only, `net session` → access denied). |
| Linux | WSL2 Ubuntu 24.04.3 LTS, kernel 6.6.87.2-microsoft-standard-WSL2, x86_64, root (uid 0), BTF present, `CAP_BPF`/`CAP_PERFMON` in the bounding set, `kernel.unprivileged_bpf_disabled=2`. Not a bare-metal kernel. |

The Windows token matters: `aegis-etw.exe` refuses to start without an
elevated token (exit 2), so no live ETW number exists in this document.

### 1.3 Deliberately not re-used

The ETW live counts in `aegis-ebpf/README.md` (95 events in one session) and the
evidence in `docs/KERNEL_AND_DRIVERS.md` were **not** copied: the helper cannot
run in this session, so the row is *not measured* with that reason. The same
applies to auditd (not installed) and YARA (binary absent).

## 2. Inventory

### 2.1 `internal/telemetry` — `METRICS_REPORT` snapshot

The payload is one `METRICS_REPORT` every `telemetry_interval`, default 10 s
(`internal/config/config.go`), i.e. **6/min**. Both platform collectors call
`enrichSnapshot`, so the caps below are shared.

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `telemetry.go` | Snapshot types and `Collector` interface; defines the `METRICS_REPORT` body | `processes` (≤25), `users`, `network_flows` (≤50), CPU/RAM/disk/network counters, `anomalies` | 10 s (default) | Windows **9,896 B** at 25 processes + 50 flows; Linux **3,598 B** at 25 processes + 0 flows | **6/min** | Collection time 102 ms Windows, 32 ms Linux. |
| `gopsutil.go` | Active enrichment: process metadata cache, connections, users, anomalies | process list sorted by CPU (cap 25), flows (cap 50), user list | included in snapshot | included above | 6/min | Metadata cache TTL 30 s; process sampling rotates in 3 groups. On Linux `parentPIDs()` is nil and `enrichProcesses` fills `parent_pid` with `Ppid()` per new PID (S2); the 0/25 glitch is the pre-S2 baseline (§5.4). |
| `collector_windows.go` | Windows `NewCollector` | CPU, RAM, disk, network counters, then `enrichSnapshot` | 10 s | **9,896 B** | 6/min | 25 processes, 50 flows, 0 users on this host. |
| `collector_linux.go` | Linux `NewCollector` | `/proc` CPU/RAM/disk/network, then `enrichSnapshot` | 10 s | **3,598 B** | 6/min | 25 processes, 0 flows (no ESTABLISHED TCP at measurement time), 1 user. |
| `collector_other.go` | Unsupported-OS collector | No snapshot fields | — | — | — | **Not measured, reason:** not built for Windows/Linux; no event kind. |
| `ppid_windows.go` | Toolhelp snapshot → `parent_pid` map | PID→PPID map | per snapshot | included in payload | 6/min | One snapshot for all PIDs (~1 ms), avoids per-process `Ppid()`. |
| `ppid_other.go` | Non-Windows stub | returns nil | per snapshot | — | — | Linux no longer depends on the stub: `enrichProcesses` calls `Ppid()` when the map has no entry (S2). Before S2 the comment claimed `/proc` was read but nothing did it, so Linux `parent_pid` was always 0. |
| `system_gopsutil.go` | `SystemInfo()` control payload (not an event) | `cpu_model`, `os`, `os_version`, `total_ram` | on demand | **99 B** Linux, **117 B** Windows | — | Used by the control/heartbeat path, not the event stream. |
| `util.go` | Helpers (`round1`, path/format helpers) | — | — | — | — | **Not measured, reason:** no event kind; volume is included in the snapshot. |

### 2.2 `internal/kernel` — eBPF, auditd, evidence, probe

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `ebpf.go` | Parse collector lines and convert to report maps | `pid`, `ppid`, `comm`, `filename`, `ts_ns`, `boot_id`, `seq`, `provenance`, `quality`, plus `CONNECTION_ESTABLISHED` remote | continuous stream | raw **126.92 B** mean (125–150) during burst; **134.01 B** idle; report **395–397 B** | **402/min idle** (67 lines/10 s: 4 created, 63 exited) | 50-process burst: 50 created + 50 exited in 11 ms. Exit events carry `ppid=0`; report drops `exit_code`; `ts_ns` is boot-relative and the report timestamp is ingest time. |
| `auditd.go` | Parse `type=SYSCALL/EXECVE` audit records; tailer with interleaved-record handling | `pid`, `ppid`, `uid`, `comm`, `exe`, audit timestamp | tail of `/var/log/audit/audit.log` | **390 B** Windows, **392 B** Linux for one synthetic record | **Not measured, reason:** auditd not installed (`systemctl is-active auditd` → inactive, `/var/log/audit` absent). Parser result measured with a synthetic record. |
| `evidence.go` | Host evidence snapshot (`Collect`, `EvidenceSummary`) | capabilities, units, ssh keys, container flag, degraded list | on demand | summary **218 B** Linux / **88 B** Windows; full **72,897 B** Linux / **41 B** Windows | — | `Collect` reads 427 systemd units on this WSL host; Windows returns an almost empty object (`not-linux`). |
| `evidence_uid_unix.go` | UID mapping helper for evidence | uid→user | on demand | included in `Collect` | — | **Not measured, reason:** helper only; no event kind. |
| `evidence_uid_windows.go` | Windows uid stub | — | — | — | — | **Not measured, reason:** helper only; no event kind. |
| `probe.go` | Kernel capability probe | `kernel`, `profile`, `btf`, `caps`, `reason` | on demand | **97 B** Linux (profile `full`), **60 B** Windows (profile `absent`, `not-linux`) | — | Profile is `full` on this WSL2 kernel; not a bare-metal result. |

### 2.3 `internal/networkscan` — scan result

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `scan.go` | Ping + TCP connect scan of a CIDR | `cidr`, `scan_hosts[]` with `ip_address`, `hostname`, `open_ports`, `os_guess` | on demand (command) | **155 B** Windows, **138 B** Linux for 1 host / 2 ports | one per scan | Bounds: /24 minimum prefix, 20 ports, 50 ms–1 s timeout. S1 baseline had no `event_type`, only open ports (no state), no size cap; S4 payload changes are in §10.2. 648 ms Windows vs 24 ms Linux (DNS + ICMP differences). |

### 2.4 `internal/event` — envelope

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `event.go` | Canonical schema-v2 envelope and `Validate` | all optional v2 fields (`boot_id`, `session_id`, `signature`, `provenance`, `quality`, `sampling`, `drop_reason`, …) plus `command_line_raw` and `parent_chain` (S2) | per event | **165 B** minimal event; **435.5 B** mean / **807 B** max in the monitor run; **592.5 B** mean Linux monitor | — | The agent caps `command_line` and `command_line_raw` at 4,096 bytes on a rune boundary (S2, §5.6). |

### 2.5 `internal/guard/etw` — Windows kernel telemetry

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `etw.go` | Parse `aegis-etw.exe` JSON lines into `PROCESS_CREATED` / `PROCESS_EXITED` / `CONNECTION_ESTABLISHED` | `pid`, `ppid`, `comm`, `filename`, `cmdline`, `ts_wall_ns`, `provenance`, `quality`, `remote`/`proto`/`direction` | continuous stream while elevated | created **419 B**, exited **334–335 B**, connection **458 B** (parse measured) | **Not measured, reason:** helper exits 2 with a filtered token (`administrator privileges are required`). | Parser and quality mapping covered by unit tests. README live counts not reused. |
| `watchdog.go` | Supervises the ETW helper, bounded backoff, restart counter | no event kind; exposes `Running`, `Restarts`, `LastReason` | supervision loop | — | — | **Not measured, reason:** no live ETW process to supervise non-elevated. Restart behaviour covered by unit tests. |

### 2.6 `internal/guard/fim` — file integrity

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `fim.go` | fsnotify watcher with hash baseline | `event_type=FILE_MODIFIED`, `process_name`=file name, `process_path="FILE"`, `file_hash`, `command_line` description, `event_id` | event-driven, 750 ms debounce | **459.75 B** Windows (397–484), **423.5 B** Linux (361–447) | 0/min idle; **4 events for 3 scripted operations** (create, modify, delete) | Caps: 8 MiB hash, 5,000 files, 64 MiB baseline, 64 dirs. Changes outside watched paths are structurally invisible; the debounce keeps the last event per key. |

### 2.7 `internal/guard/monitor` — process polling

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `monitor.go` | 1 s process poll; dedupe by PID+start time; heuristics | `pid`, `parent_pid`, `parent_process_name`, `process_name`, `process_path`, `user`, `file_hash`, `thread_count`, `command_line`, `command_line_raw`, `parent_chain`, `session_id`, `proc_start_ns`, `signature` (Windows), `provenance=polling`, `quality` | 1 s | **435.5 B** mean / **788 B** max Windows idle; **592.5 B** mean / **595 B** max Linux idle | **114/min** Windows idle; **8/min** Linux idle | Path/command line/user/session are captured in one pass before signature lookup, so a slow PowerShell cannot strip them from a later event (S2). `signature` is `authenticode-trusted`, `unsigned:not-signed`, `invalid:*` or `unknown`, never a merged value. Short-lived recovery: **5/50** Windows, **0/50** Linux (§6). |
| `commandline.go` | Command-line normalisation and 4,096-byte cap helpers | helper; no event kind | per new process | included in monitor event | included in monitor rate | **Not measured separately, reason:** helper in the monitor event path; volume included in `monitor.go`. |
| `identity.go` | PID+start-time identity and snapshot diff | helper; no event kind | per snapshot | — | — | **Not measured separately, reason:** helper; identity rules covered by tests. |
| `parents.go` | Bounded parent-chain builder (8 links) | helper; emits `parent_chain` inside monitor events | per new process | included in monitor event | included in monitor rate | **Not measured separately, reason:** helper in the monitor event path. |
| `session_linux.go` | Linux `/proc/<pid>/sessionid` reader | helper; fills `session_id` | per new process | included in monitor event | included in monitor rate | **Not measured separately, reason:** helper in the monitor event path. |
| `session_other.go` | Non-Windows/non-Linux session stub | helper; returns `unknown` | per new process | — | — | **Not measured separately, reason:** no event kind on unsupported OSes. |
| `session_windows.go` | `ProcessIdToSessionId` reader | helper; fills `session_id` | per new process | included in monitor event | included in monitor rate | **Not measured separately, reason:** helper in the monitor event path. |
| `signature.go` | Authenticode result parser into distinct signature values | helper; fills `signature` and `publisher` | per new process (cached) | included in monitor event | included in monitor rate | **Not measured separately, reason:** helper in the monitor event path; live results in §9. |

### 2.8 `internal/guard/yara` — on-demand scanner

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `yara.go` | Executes the vendor YARA CLI; returns `rule` + `file_path` matches | no event kind of its own; the caller decides what to emit | on demand, 120 s timeout | — | — | **Not measured, reason:** no `yara64.exe` in the tree and no rules/binary installed; `Available()` fails closed, so a scan that did not run is never ack'd as success. |

## 3. Volume summary (inputs for the S6 budget)

| Event kind | Measured rate | Mean bytes | Bytes/min (measured) | Source |
|---|---:|---:|---:|---|
| `METRICS_REPORT` Windows | 6/min (10 s) | 9,896 | **59,376** | telemetry |
| `METRICS_REPORT` Linux | 6/min (10 s) | 3,598 | **21,588** | telemetry |
| `PROCESS_CREATED`/`EXITED` Windows (poll) | 114/min idle | 435.5 | **49,647** | monitor |
| `PROCESS_CREATED`/`EXITED` Linux (poll) | 8/min idle | 592.5 | **4,740** | monitor |
| `PROCESS_CREATED`/`EXITED` eBPF raw | 402/min idle | 134.01 | **53,872** | eBPF collector |
| `PROCESS_CREATED`/`EXITED` eBPF report | 402/min idle (if all reported) | ~396 | **~159,000** | `EventToReport` |
| `FILE_MODIFIED` | 0/min idle; 4 per 3 operations | 423.5–459.75 | event-driven | FIM |
| Scan result | per invocation | 138–155 (1 host) | event-driven | networkscan |
| ETW process/connection | — | 334–458 (parse) | **not measured** | ETW helper |

The measured idle floor on this Windows host is therefore about **109 KB/min**
(telemetry + monitor) before ETW and command responses; the Linux floor is
about **26 KB/min** (telemetry + monitor) plus **54 KB/min** of raw eBPF. eBPF
and the polling monitor can describe the same process twice: the budget and the
dedupe rule must account for that, not just sum the rows.

## 4. Windows / Linux parity

| Capability | Windows | Linux | Gap |
|---|---|---|---|
| Process create/exit | Toolhelp poll 1 s (`monitor`) or ETW when elevated | `/proc` poll 1 s (`monitor`) or eBPF `do_exit`/exec | Polling is 1 s on both; eBPF/ETW are the only sub-second sources. |
| Parent chain | `parent_pid` + `parent_process_name` (25/25 telemetry, 114/114 monitor) | Monitor 55/55; telemetry filled by the S2 `Ppid()` fallback (**pre-S2: 0/25**) | eBPF exit still has `ppid=0` (S3); polling now carries the chain on both OSes. |
| Command line | Monitor on first sight; ETW carries `cmdline` | Monitor first sight; eBPF has no command line | eBPF cannot answer "what arguments"; auditd can, if installed. |
| User / session | `user` from token; `session_id` via `ProcessIdToSessionId` (S2) | `user` from `/proc`; `session_id` from `/proc/<pid>/sessionid` (S2) | The value is `unknown` when the process already exited; ETW/eBPF streams do not carry a session id. |
| Binary signature | `authenticode-trusted` / `unsigned:not-signed` / `invalid:*` / distinct `unknown` (S2) | not available (`unknown`) | Expected OS gap. The PowerShell 7 module-shadowing defect that turned signed binaries into `Unknown` is fixed in S2. |
| File events | fsnotify (ReadDirectoryChangesW) | fsnotify (inotify) | Same schema and hash; path syntax differs. |
| Network flows | gopsutil, 50 flows observed | gopsutil, 0 flows observed (no ESTABLISHED TCP) | Same code path; Linux flow attribution still unproven on a busy host. |
| Network scan | ICMP + TCP, 648 ms for 1 host | ICMP + TCP, 24 ms for 1 host | Same result shape; Windows latency dominated by DNS/ICMP. |
| Kernel source | ETW Kernel-Process/Kernel-Network (needs elevation) | eBPF tracepoint/kprobe (needs CAP_BPF/root) or auditd | No common kernel source; parity is at the event shape, not the mechanism. |
| Short-lived processes | ETW 50/50 on an elevated run (§9); polling 5/50 | eBPF 50/50; polling 0/50 | Windows proof measured elevated (`s2-windows-etw-burst.md`); Linux WSL2 proof measured. |

## 5. Blind spots and silent failures

Each item is a candidate for S2–S5, not a claim that the sensor is healthy.

1. **eBPF load failures are silent to the heartbeat.** `bootstrapSensorStreams`
   computes `mode` from configuration before `streamEBPF` starts
   (`internal/agent/agent.go:351-360`). If `cmd.Start()` fails,
   `streamEBPF` only logs `avvio collector eBPF fallito`
   (`agent.go:899-901`) and returns; `sensorSummary["mode"]` stays `full`.
   A bad object path exits 1 with zero stdout lines (measured), which is
   indistinguishable from a healthy sensor with no events. S3.
2. **`SensorMode` does not speak C5.** `internal/kernel` returns
   `full|partial|fallback|unavailable`; `CONTRACTS.md` C5 requires
   `ebpf|fallback|etw|none`. The mapping is not exposed. S3.
3. **Polling cannot see a process that lives inside one interval.** Measured:
   Linux burst of 50 in 76 ms → polling emitted **0** events; eBPF emitted
   **50 created + 50 exited**. On Windows process creation costs ~0.2–0.7 s
   per process on this host, so the same 50-process burst spread over
   11–16 s and polling still recovered only **5/50** created and **0/50**
   exited. S2 leaves the poll interval alone: eBPF is the Linux answer and
   ETW the Windows one.
4. **Linux telemetry loses the parent.** `ppid_other.go` returns nil and
   `enrichProcesses` replaces the `/proc` list, so `parent_pid` was **0/25**
   on Linux while Windows was 25/25. The monitor path is not affected
   (55/55). **Fixed in S2:** `enrichProcesses` calls `Ppid()` when the map has
   no entry. The 0/25 number is the pre-S2 baseline.
5. **The exit stream is noisy and parentless.** `do_exit` fires per thread;
   idle 10 s produced 4 created vs 63 exited, all with `ppid=0`, and
   `EventToReport` drops `exit_code`. The consumer cannot correlate an exit
   with its create or its parent. S2/S3.
6. **Command line and signature lose information.** Monitor stores the raw
   command line with no declared cap (Brain caps at 4,096); path/command line
   are only present on the first event; `signature` is
   `unsigned:Unknown`, so "not signed", "signature check failed" and
   "unknown" are one value. **Fixed in S2:** the raw line is kept in
   `command_line_raw`, both fields are capped at 4,096 bytes on a rune
   boundary, the normalised form is `command_line`, and the signature values
   are distinct (`authenticode-trusted`, `unsigned:not-signed`, `invalid:*`,
   `unknown`). Path/command line still describe the creation event, by design.
7. **Telemetry caps are silent.** 25 processes and 50 flows are hard cuts
   (`gopsutil.go`), with no `sampling`/`drop_reason` marker. S6.
8. **Scan results have no event contract.** The payload is
   `{"cidr":..., "scan_hosts":[...]}` without `event_type`, state, or an
   explicit size cap; hosts are limited to /24 and 20 ports by validation.
   Name resolution is cheap on both hosts (hostname present), but a slow DNS
   server can dominate the 648 ms Windows run. S4.
9. **ETW cannot start without elevation, and that is only a stderr line.**
   The helper exits 2 before opening a session; there is no metric and no
   `sensor_mode` change (§5.1). The watchdog cannot help because the helper
   never starts. S3 (exposure) / WS-G (payload).
10. **FIM is bounded and debounced.** 64 watched dirs, 5,000 files, 64 MiB
    baseline, 750 ms debounce; rapid writes to the same path collapse to the
    last event. Changes outside watched paths are not "missing events", they
    are outside the monitor by design.
11. **YARA fails closed, but silently from the event stream.** A missing
    binary returns an error to the caller and no match; the capability is
    advertised as `yara_scan=false`, but there is no scan event unless the
    command layer reports one. Out of S1 scope; listed so the absence is not
    mistaken for "clean".
12. **eBPF timestamps are boot-relative.** `ts_ns` is monotonic since boot;
    the report adds `ts_monotonic_ns` but sets `timestamp` to ingest time, so
    the event's real wall time is lost unless `ts_wall_ns` was supplied.

## 6. Short-lived burst evidence (S2 input)

A 50-process burst, same binary, measured separately from the steady state.

| Source | Host | Burst wall time | Created recovered | Exited recovered | Notes |
|---|---|---:|---:|---:|---|
| eBPF collector | Linux / WSL2 | 11 ms | **50/50** | **50/50** | Raw lines, `comm=true`, ppid present on create. |
| Polling monitor | Linux / WSL2 | 76 ms | **0/50** | **0/50** | 1 s ticker; the processes were gone before the first poll. |
| Polling monitor | Windows 11 | 16.4 s (Go no-op; ~0.33 s/process) | **5/50** | **0/50** | Host process creation is the bottleneck; the burst is not sub-second, yet 90% was still missed. |
| ETW helper | Windows 11 elevated | 41.6 s for 50 | **50/50** | **50/50** | Measured 2026-12-12 on an elevated run, 50 distinct PIDs (`s2-windows-etw-burst.md`, §9). |
| ETW helper live gate (Go supervisor) | Windows 11, operator-approved UAC | **4.283 s** for 50 | **50/50** | **50/50** | Measured 2026-12-25 with branch-built helper sha256 `09729afb...`; 50 distinct PIDs, `ts_wall_ns` matched event timestamp, schema v2, provenance `etw`; helper killed, restarted via `--replace`, restarted stream 3/3; `restarts=1`, `start_failures=0` (§12.3). |
| C no-op control | Windows 11 | 11.1 s for 50 (0.74 s for one) | — | — | Confirms the ~0.2–0.7 s per-process cost is host-side, not the Go harness. |

Consequence for S2: on Linux the eBPF path and on Windows the elevated ETW
path both satisfy "fully recoverable" with a 50/50 measured burst (Windows
re-verified 2026-12-25, §12.3). Polling remains the fallback, and its 5/50
Windows and 0/50 Linux figures stand. S2 did not change the polling interval;
it added the provenance fields and the signature values (see §9).

## 7. Not measured, with reason

| Item | Reason |
|---|---|
| Live ETW process stream | Measured 2026-12-25 via operator-approved UAC and an isolated lab session (§6, §12.3). Active-ETW CPU overhead, sustained load, buffer pressure and Windows Server remain unmeasured. |
| Live auditd stream | WSL Ubuntu 24.04.3 (kernel 6.6.87.2-microsoft-standard-WSL2) was tested as root on 2026-12-25: auditd installed temporarily, but kernel audit control is denied (EPERM) from the WSL distro PID namespace even with full capabilities (§12.7). No live records/rotation; parser/tailer remain unit-tested. |
| Live YARA scan | No `yara64.exe` / rules in the tree; `Available()` is false. |
| Bare-metal Linux eBPF | Only WSL2 6.6.87.2 was available; BTF and caps are present, but this is not a distribution kernel. |
| macOS collectors | Not implemented by design (EndpointSecurity entitlement); polling fallback only. |
| Windows kernel callbacks | Out of scope by the WS-S plan; ETW is the supported source. |
| 24 h soak / worst-case fleet volume | Not run here; S6 owns the budget and the sampling behaviour. |

## 8. What this means for the next tasks

- **S2** (done in code, partial evidence; §9): provenance fields, a complete
  parent chain with start times, Linux PPID, session, normalised and capped
  command line with the original in a second field, distinct signature values,
  and PID-reuse tests. The Windows burst remains blocked until ETW can run
  elevated; the document records 5/50 instead of claiming 50/50.
- **S3** must turn a failed eBPF start into one warning, one metric and an
  honest C5 value, and add the eBPF/auditd parity test. Module diffing needs a
  schema/consumer decision before it can be an event (no `MODULE_*` kind exists
  today).
- **S4** can normalise the scan result, add port state and the size cap with a
  test; the `NETWORK_FLOW` seam stays blocked until WS-R R1 creates
  `internal/flow/`. No second producer will be added.
- **S5/S6** need approval; S5 is the only place where the schema is promoted
  and frozen, and S6 owns the budget number derived from §3.

## 9. S2 delta (2026-12-12)

Code and tests landed after the measurements above; the byte and rate columns
were not re-measured and remain the S1 numbers.

- `monitor` now emits `command_line_raw`, `parent_chain` (PID, name, path,
  start time per link, bounded at eight links), `session_id` and a distinct
  `signature`. A process is identified by `(pid, start time)` with an explicit
  fallback when the start time is not readable yet; PID reuse and reappearance
  have tests.
- Details (path, user, command line, session) are captured in a first pass over
  the new processes, before the Authenticode lookup. The probe that started
  `PING.EXE` produced all of them with `session_id=1`, `provenance=polling` and
  `quality=degraded:parent-chain-incomplete` (the chain stopped at
  `opencode-pty.exe`, whose parent was already gone). A second pass resolves
  signatures with a 5 s timeout and a 10 min per-path cache.
- `platform.Authenticode` prepends the Windows PowerShell module path. On this
  host, a PowerShell 7 `Microsoft.PowerShell.Security` shadowed the 5.1 module
  and every signed binary came back `Unknown`; after the fix `cmd.exe` and
  `PING.EXE` return `Valid` with a Microsoft publisher.
- Linux telemetry reads `Ppid()` per new PID when the toolhelp map is absent;
  the WSL2 test asserts a non-zero parent.
- The Windows 50/50 burst was closed later on 2026-12-12 by an elevated run
  (`s2-windows-etw-burst.md`, STATUS S2 block); polling remains 5/50 on this
  host and the doc says so.

## 10. S3/S4 delta (2026-12-13)

Code and tests landed after the S1 measurements; the byte columns are not
re-measured unless stated.

### 10.1 S3 — kernel source, module diff, honest mode

| File | Event / role | Fields | Cadence | Bytes/event | Events/host/min | Notes |
|---|---|---|---|---|---|---|
| `modules.go` | Parse `/proc/modules`, diff two snapshots, deterministic ordering | `module_name`, `module_action` (`added`/`removed`), `module_load_path` (empty: not exposed), `module_count`, `provenance=proc-modules` | 30 s poll | **not measured** (new file; parser/diff unit-tested on Windows and Linux; an event is a small fixed object, no process payload) | 0/min idle; one per changed module | The first successful read is the baseline; a failed first read is retried and does not emit every module as "added". A module loaded and unloaded inside one 30 s window is invisible. **No `pid`**: `/proc/modules` does not expose the loader. |

- A failed eBPF start now produces one warning, one `sensor_start_failures`
  increment, `last_error` in the sensor payload and `sensor_mode=fallback`
  (blind spots §5.1 and §5.2 closed in code; the warning/counter is covered by
  `TestEBPFFailureDeclaresFallback`).
- `SensorMode` now speaks the C5 closed set `ebpf | fallback | etw | none`;
  `kernel_profile` (`full | partial | absent`) stays a separate field and is
  documented in `docs/KERNEL_AND_DRIVERS.md`.
- The eBPF/auditd parity test exists and runs in CI (`parity_test.go`).
- ETW start failure is visible as `sensor_mode=fallback` plus
  `etw_last_reason`, but it does **not** increment `sensor_start_failures`:
  that counter is wired to the eBPF spawn path only. The helper's exit 2 with a
  filtered token remains a documented limitation (§5.9), not a claimed fix.

### 10.2 S4 — scan payload

`scan.go` now returns, per host, the existing `open_ports` array **plus**
`ports[{port,state}]` with the closed states `open | closed | filtered |
unknown`, and `name_resolution` (`reverse-dns | none`) from a bounded 500 ms
lookup. The report gains `hosts_total` and `truncated`; a 1 MiB cap drops hosts
from the tail and sets `truncated=true`, so a capped report cannot look complete.
`open_ports` is unchanged for consumers that only read it.

The Windows refused-port defect is fixed: Go's `syscall.ECONNREFUSED` is
`536870934`, the Winsock stack reports `10061`, and the classifier now matches
the numeric values (plus `10054` for a reset peer) instead of one constant, so a
refusal is `closed` and not `unknown`.

The flow seam is still blocked: `internal/flow/` does not exist yet, so S4
imports nothing and adds no second `NETWORK_FLOW` producer. The scan is a
command result, not an event kind; `event_type` was not invented for it.

**Correction (2026-12-25):** at HEAD `532eda3`, `aegis-agent/internal/flow/`
exists with Go sources (WS-R). The eight WS-S packages do not import it and
contain no `NETWORK_FLOW` producer (grep over the owned packages). The paragraph
above records the 2026-12-13 state and must not be cited as current; the
single-producer acceptance belongs to WS-R, and S4 adds no second producer.

## 11. I1 reliability/visibility delta (2026-12-25)

Code and tests only; byte/rate columns above are not re-measured. No live stack,
service, driver or host configuration was changed. The separate Windows ETW
live gate is recorded in §12.3.

| Area | Change | Tests |
|---|---|---|
| ETW supervisor (`guard/etw/watchdog.go`) | `Restarts()` now counts only recovery after a stream that had actually started ended; failed start attempts increment `StartFailures()` instead of faking restarts; explicit `Stop()` is not a restart. `etw_last_reason` still carries the failure reason. | `TestSupervisorRestartsAfterStreamEnds`, `TestSupervisorStartFailuresAreNotRestarts`, `TestSupervisorStopDoesNotCountAsRestart` |
| ETW parser (`guard/etw/etw.go`) | `timestamp` uses the helper's `ts_wall_ns` when present (ingest time only as fallback); connection events without `remote ip:port` rejected; `ts_ns` keeps nanosecond range via JSON number decoding. | `TestParseETWUsesEventWallTime`, `TestParseETWRejectsOrphanSequenceAndGarbage` |
| ETW binary check (`guard/etw`) | `TestFileSHA256` checks the real digest; `Source.Available` covers disabled, not-windows, relative-path, binary-missing, unsigned-without-pin, hash-mismatch and matching pin. | `TestFileSHA256`, `TestSourceAvailableReportsEveryFailureReason` |
| auditd tailer (`kernel/auditd.go`) | Only complete newline-terminated lines advance the offset; a partial trailing record is read on the next poll. Rotation/replacement is detected with `os.SameFile` even when the new file is larger than the old offset; a missing file resets the baseline. `ParseAuditRecord` marks a missing `exe` as `degraded:missing-exe`. | `TestAuditdTailerWaitsForCompleteRecord`, `TestAuditdTailerConsumesCompletePrefixAndBuffersTail`, `TestAuditdTailerReloadsAfterRotationWithLargerFile`, `TestParseAuditRecordDegradesWhenExeIsMissing` |
| eBPF report (`kernel/ebpf.go`) | `EventToReport` uses `ts_wall_ns` for `timestamp` when present and carries nanosecond fields as `int64`; missing `comm` yields `process_name=unknown` with `quality=degraded:missing-comm`; connection events without `remote ip:port` are rejected. | `TestEventToReportUsesWallClockAndPreservesNanoseconds`, `TestEventToReportMarksMissingCommAsDegraded`, `TestParseLineRejectsConnectionWithoutRemote`, `TestBatcherCountsOverflowDrops`; parity test normalises `json.Number` |
| Process monitor (`guard/monitor/monitor.go`) | `quality=full` is no longer claimed when `fillDetails` leaves path, user or command line empty: reasons `degraded:path-unavailable`, `user-unavailable`, `command-line-unavailable` are appended. The metadata cache keeps the executable path, so a cached parent still contributes `process_path` to a child's `parent_chain`. | `TestMakeEventCarriesProvenanceAndExplicitUnknowns`, `TestMakeEventFullQualityWhenDetailsAreAvailable`, `TestMakeEventReportsDegradations`, `TestScanParentChainCarriesCachedParentPath` |
| FIM (`guard/fim/fim.go`) | Watcher errors are counted and the last error is retained (`Errors()`, `LastError()`) instead of only being logged. When the fsnotify loop ends because its channels close, the monitor marks itself unavailable (`Available()==false`, `Apply` refuses) and records `watcher-closed`. | `TestFIMRecordsWatcherErrors`, `TestFIMBecomesUnavailableWhenWatcherCloses` |
| eBPF/auditd report (`kernel/ebpf.go`) | Raw collector keys `session`, `integrity`, `namespace` are mapped to the canonical event names `session_id`, `integrity_level`, `net_namespace`; canonical input is accepted too. | `TestEventToReportUsesCanonicalV2FieldNames` |
| Live ETW gate (`guard/etw/etw_live_test.go`) | Opt-in test uses the branch-built helper with a pinned SHA-256 and an isolated lab session; it verifies `Source.Available`, a 50-process burst, helper kill/restart with `--replace`, and an explicit Stop. | `TestETWLiveHelperBurstAndSupervisor` (executed elevated 2026-12-25, §12.3); `TestSourceHelperArgsDefaultAndIsolatedSession` |
| S6 budget + delivery (`internal/agent/agent.go`, `flow.go`, `guard/budget/budget.go`) | One limiter per agent is created in `New`; `bootstrapSensorStreams` creates the budget and outbox before collector goroutines. `emitGuardEvent`, eBPF (`handleEBPFLine`), auditd (`handleAuditdEvents`), `KERNEL_MODULE_CHANGE` (`emitKernelModuleChanges`) and `NETWORK_FLOW` (`flow.go`, all profiles) go through `admitSensorEvent` and the shared outbox/spool. The local eBPF batcher/direct POST is removed. Budget `Snapshot` carries `MaxBytes`; the heartbeat `sensor` object reports `budget_events/bytes/dropped/max_events/max_bytes` and `outbox_failed`. | `TestSensorReportBudgetSamplingDropAndLogs`, `TestSensorReportBudgetByteAxis`, `TestKernelSensorReportsUseBudgetAndOutbox`, `TestSensorReportSpoolAndReplay`, `TestSensorSpoolCorruptionCounted`, `TestFlowSenderUsesBudgetAndOutboxInSensorProfile`, `TestSensorEventsUseBudgetFallbackWithoutOutbox` |
| Heartbeat/FIM/ETW counters (`internal/agent/agent.go`) | `etw_start_failures` and `fim_watcher_errors` (counts only; raw FIM `LastError` excluded) are in `sensorSnapshot()`, the heartbeat `sensor` object and endpoint capabilities; `fim` availability is live; `sensor_start_failures` stays eBPF-only; sensor-profile heartbeat now uses the full `sensorState()`. | `TestSensorHeartbeatPayloadCarriesCounters`, `TestGuardHeartbeatCarriesETWAndFIMCounters`, `TestUnifiedCapabilitiesMergeBothProfiles`, `TestETWModeDoesNotOutliveItsCollector` |

Still open and outside this lane's write scope (updated 2026-12-25 after wiring):

- `exit_code` is emitted by `aegis_etw.c` and `aegis_collector.c` and allowed by
  `EVENT_SCHEMA_V2.md` §3, `event.schema.json` and `check-contract.py`, but
  `internal/event.Event` has no field and `kernel.EventToReport`/`etw.ParseLine`
  drop it. C2 is frozen: needs a contract change plus Brain/UI consumers.
- Telemetry caps (25 processes / 50 flows) and partial enrichment failures
  remain silent (blind spots §5.7); the wire marker needs WS-G/C5 wiring
  (proposal in §12.1).
- `docs/OPERATIONS.md` has no S6 budget section at this HEAD; adding it is
  WS-D's path (C9).
- Live auditd and bare-metal eBPF tests were not run in this pass (same
  environment limits as §7). The Windows ETW live gate was executed on
  2026-12-25 with operator-approved UAC and an isolated lab session (§12.3);
  heartbeat counter wiring was completed after that run and tested without
  repeating the elevated gate (§12.4).

## 12. S6 budget, coverage and live gate handoff (2026-12-25)

### 12.1 S1 coverage and S6 declaration

- **S1 coverage:** 30/30 non-test `.go` files in the eight owned packages appear
  in a table in this document (§2.1–§2.8, §10.1 and the helper rows in §2.7).
  No S1 measurement was re-run; the byte/rate columns remain the 2026-12-12
  baseline.
- **S6 declared budget (inventory side):** **6,000 events/min** and **16 MiB/min**
  per host, one-minute window; over budget the agent keeps one event in four
  (`sampling=sampled:1-in-4`) and logs a warning with the real dropped count.
  Under budget nothing is marked. This matches `docs/EVENT_SCHEMA_V2.md` §6 and
  `internal/guard/budget/budget.go`.
- **S6 enforcement status (updated 2026-12-25):** at `532eda3` enforcement was
  partial (`emitGuardEvent` only). It is now wired for every sensor event path:
  guard events (monitor/FIM/ETW), eBPF (`emitSensorReport`),   auditd (`emitSensorReport`), `KERNEL_MODULE_CHANGE` (`emitSensorEvent`) and
  `NETWORK_FLOW` (`flow.go`, all profiles). `New` creates one limiter;
  `bootstrapSensorStreams` creates the budget and spool-backed outbox before any
  collector goroutine starts. The eBPF local batcher use/direct POST was removed
  in favour of the outbox's batching; when no outbox exists (unit/fallback path)
  events still pass the S6 limiter before direct POST. Over-budget samples carry
  `sampling=sampled:1-in-4`, refused events are not sent, and every decision logs
  a warning with the real dropped count. The heartbeat `sensor` object now
  carries `budget_events`, `budget_bytes`, `budget_dropped`, `budget_max_events`,
  `budget_max_bytes` and `outbox_failed`. `docs/OPERATIONS.md` still has no
  budget section at this HEAD; adding it is WS-D's path (C9). No C2 change was
  needed.
- **Monitor/FIM visibility (wired 2026-12-25):** `sensorSnapshot()` adds
  `etw_start_failures` and `fim_watcher_errors` (counts only; raw
  `LastError()` text with local paths is intentionally not sent); `sensorState()`
  adds the same live values and live `fim` availability; endpoint
  capabilities surface `etw_start_failures`, `fim_watcher_errors` and live
  `fim`. `sensor_start_failures` keeps its eBPF-only meaning. The sensor-profile
  heartbeat also uses the full `sensorState()` so sensor-only hosts see budget,
  outbox and flow counters. Covered by
  `TestSensorHeartbeatPayloadCarriesCounters` and
  `TestGuardHeartbeatCarriesETWAndFIMCounters`.
- **Telemetry cap visibility handoff (WS-G/C5):** `internal/telemetry` caps
  processes at 25 and flows at 50 without marking the snapshot. Exact proposal:
  add additive fields `processes_total`, `processes_truncated`, `flows_total`,
  `flows_truncated` (and optional `enrichment_degraded`) to the snapshot and
  `METRICS_REPORT` payload in `internal/agent/agent.go`, then map them in
  WS-A/WS-U. C5 keeps the v4.3 telemetry payload, so no wire field is invented
  here; this remains an open visibility gap, not claimed fixed.
- **C2 additive change proposal (not implemented, freeze respected):** add
  optional integer `exit_code` to `event.Event` (`exit_code,omitempty`), map
  it in `kernel.EventToReport` and `etw.ParseLine`, then update
  `docs/EVENT_SCHEMA_V2.md` §3, `event.schema.json`, `check-contract.py`,
  Brain ingest, rules and timeline consumers in the same change; default is
  absent when the OS does not provide it (Linux/ETW do; auditd can derive from
  `exit=` if desired). Tests: validator accepts optional non-negative int and
  rejects wrong type; Go round-trip; producer mapping for eBPF/ETW; Brain/UI
  mapping tests. Rollback: omit the optional field. Owner: WS-S schema change
  with WS-A/WS-DT/WS-U in the same PR; Brain/frontend paths are outside this
  lane.
- **C2 doc/schema drift to align with the same change task (no field change):**
  `EVENT_SCHEMA_V2.md` §2 still lists `signature=authenticode-untrusted` and
  calls `command_line_raw` uncapped while the code emits
  `unsigned:not-signed`/`invalid:*` and caps both fields at 4,096 bytes;
  `event.schema.json` still types raw `session`/`integrity`/`namespace` while
  reports emit `session_id`/`integrity_level`/`net_namespace`. Align the frozen
  document, JSON schema and validator in one contract-change PR; this lane did
  not edit the frozen file out of band.

### 12.2 Live gate commands and status

The Windows ETW live gate executed on 2026-12-25 with operator-approved UAC and
an isolated lab session; see §12.3. The remaining gates need privilege or a host
not authorized for this test window. Do not run them against the active shared
stack.

| Gate | Target / prerequisites | Commands / tests to run | Expected evidence | Status / why not executed here |
|---|---|---|---|---|
| Windows ETW live | Windows 11 x64 host, elevated administrator token (`net session` exit 0), MinGW-w64 for the helper build or the released signed helper with its pinned SHA-256 | Build helper with `make aegis-etw.exe` in `aegis-ebpf/` (MinGW), or use the direct `windres` + `gcc` commands in §12.3 when `make` is absent. Configure process-scoped `AEGIS_ETW_ENABLED=true`, `AEGIS_ETW_PATH=<absolute path>`, `AEGIS_ETW_ALLOW_UNSIGNED=true`, `AEGIS_ETW_SHA256=<sha256>` for a pinned unsigned lab helper, then run the elevated agent/service or the opt-in live test. Burst 50 `cmd.exe /c exit` one by one; kill the helper to test the supervisor; inspect `etw_restarts`, `etw_last_reason`, `StartFailures()`/heartbeat counters | 50/50 created + 50/50 exited, distinct PIDs, `ts_wall_ns` populated, stale session replaced, watchdog restarts increment only after a started stream ends | **Executed 2026-12-25 on local lab target with operator-approved UAC: PASS** (§12.3). Heartbeat `etw_start_failures`/FIM and budget/outbox counters were wired and tested after the gate (§12.4); the live gate was not repeated. |
| Linux auditd live | Linux host with auditd installed and active, root for `/var/log/audit/audit.log` and auditctl | Add an exec rule: `auditctl -a always,exit -F arch=b64 -S execve -k aegis_exec`; run the agent with `AEGIS_AUDITD=true` and `AEGIS_AUDIT_LOG=/var/log/audit/audit.log` (default path when unset); generate execs, rotate `/var/log/audit/audit.log` and append a partial line between polls; verify emitted execs and rotation | Real auditd records parsed, partial/rotated records not lost, missing `exe` yields `degraded:missing-exe` | **Blocked 2026-12-25 after trying WSL Ubuntu as root** (§12.7): `auditctl -s`, rule add and `auditd -f` fail with `Operation not permitted`; the kernel has CONFIG_AUDIT=y/CONFIG_AUDITSYSCALL=y and root has full capabilities, but the distro runs in PID namespace `pid:[4026534097]` (not initial), so `audit_netlink_ok()` rejects audit control messages with EPERM. auditd was installed temporarily and purged; no rules/log/daemon remain. Requires a Linux host/VM where audit runs in the initial PID namespace. |
| eBPF live and bare-metal Linux | Linux kernel >= 5.8 with `/sys/kernel/btf/vmlinux`, root or `CAP_BPF`+`CAP_PERFMON`, `libbpf1`, Docker `--privileged` or local `clang`/`make`/`bpftool` | From repo root: `docker run --rm --privileged -v "$PWD/aegis-ebpf:/src" debian:bookworm-slim bash /src/ci.sh 300` (build + bench + `test-ebpf.sh`), or locally generate `vmlinux.h` with `bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`, then `make` and run the test script as root; burst check is in §6 | `EBPF_TEST_PASS`, clean collector log, 50/50 created/exited burst, `127.0.0.1:18923` connections, parity with auditd | **Blocked 2026-12-25 after trying WSL Ubuntu as root** (§12.7): current-commit build succeeded (artifact hashes recorded), but `test-ebpf.sh` and `bench.sh 50` hung in the kernel before the collector reached listening. Stacks: `perf_event_open` -> `ftrace_set_hash` (kprobe) and `perf_trace_init` (tracepoint); an earlier read-only `grep` on `/proc/sys/kernel/ftrace_enabled` also blocked in `ftrace_enable_sysctl`. Three processes remain unkillable D state; WSL was not restarted because `docker-desktop` shares the kernel with the active stack. No `EBPF_TEST_PASS`, events, 50/50 burst, connection or parity evidence from this run; bare-metal/host with healthy ftrace required. |
| Install / upgrade / rollback / uninstall | Disposable/restorable Windows host with elevation and Linux root VM, packages built from the same commit, lab stack secrets (not the shared active stack) | Build with `scripts/build-msi.ps1` (Windows) and `scripts/build-deb.sh` (Linux) per `docs/PACKAGING.md`; run install → check → enroll → service/health → upgrade from the previous published asset → verify identity/config/data retention → rollback → uninstall with the documented data policy → verify no services/files/rules remain | Lifecycle transcript, hash/sidecar verification, data retention and residual-service checks | **Partial 2026-12-25** (§12.7): Linux agent .deb lifecycle PASS in an isolated overlay/chroot on WSL Ubuntu (current-commit 5.0.0-wslprev -> 5.0.0-wslnext -> rollback -> `dpkg -r` -> `dpkg -P`; state/identity/operator-config retention checked), with the pre-existing WSL 4.3.0 install and active stack untouched. Not covered: systemd enable/start/service health, enrollment, published-asset upgrade (test packages built from this commit), server packages, and Windows MSI lifecycle. No usable Windows VM: VirtualBox `aegis-gate-vb` entry is inaccessible (no .vbox/disk, empty Logs) and no other Windows VM/disk exists; host with active `AegisAgent` is not authorized. |

### 12.3 Windows ETW live gate — executed 2026-12-25

Target checks before the run:

- Local host `MSI`, Windows 10.0.26300.0, user `ilysm`. Active `AegisAgent` service
  and two `aegis-agent.exe` processes (PIDs 24512 and 2072) were present; they were
  not stopped, reconfigured or touched. No `aegis-etw.exe` process and no ETW
  session (in particular no `AegisKernelProcess`) existed before the run.
- Helper built from branch source `aegis-ebpf/aegis-etw.c` at `716ba73` (helper
  source unchanged by commits `2a87a5a` and `8b00938`). `make` is not in the Git
  Bash PATH, so the Makefile steps were executed directly with MinGW-w64 gcc
  16.2.0 and windres 2.47:

```bash
cd aegis-ebpf
windres -i aegis-etw.rc -O coff -o ../.lab-etw/aegis-etw.res.o
gcc -O2 -Wall -specs=no-default-manifest.specs aegis_etw.c ../.lab-etw/aegis-etw.res.o \
    -o ../.lab-etw/aegis-etw.exe -ladvapi32 -ltdh -lws2_32
```

- Lab helper SHA-256: `09729afb5418f5deb5f839ca1bfc5669be8f4728f5157f5c9c1d6fecc0e7bff5`
  (`requireAdministrator` manifest present). The pin was verified by
  `Source.Available` inside the live test. The lab binary lived only in the
  temporary `.lab-etw/` directory and was removed after the run; the released
  `dist/aegis-etw.exe` was not used or changed.
- Elevated run: UAC was shown by `Start-Process -Verb RunAs` and approved on
  screen by the operator. Test variables were set only in the elevated wrapper
  process and inherited by the test child:
  `AEGIS_ETW_LIVE_TEST=1`, `AEGIS_ETW_ENABLED=true`,
  `AEGIS_ETW_PATH=<absolute lab helper>`, `AEGIS_ETW_ALLOW_UNSIGNED=true`,
  `AEGIS_ETW_SHA256=09729afb...`.

Commands:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .lab-etw/etw_lab_outer.ps1
# elevated child:
.\etw-live.test.exe -test.v -test.run '^TestETWLiveHelperBurstAndSupervisor$' -test.timeout 150s
```

The Go test used its isolated session `AegisEtwLab-10244-987071200`; the wrapper
reserved a separate guard name that was never created. The test never used the
default `AegisKernelProcess` session.

| Measure | Actual result |
|---|---:|
| Live test exit | **0** (`--- PASS: TestETWLiveHelperBurstAndSupervisor (10.70s)`) |
| Initial burst, 50 `cmd.exe /c exit` | 4.283 s, 50 distinct PIDs |
| `cmd.exe` created / exited | **50/50 created, 50/50 exited** |
| Event contract checks | `schema_version=2`, `provenance=etw`, `ts_wall_ns` present and equal to event timestamp |
| Helper kill / supervisor restart | helper PID 8096 killed; restarted PID 30888; `restarts=1`, `start_failures=0` |
| Stale session replacement | helper stderr: `replacing existing session AegisEtwLab-10244-987071200` |
| Restarted stream | 3 `cmd.exe` burst in 214 ms; **3/3 created, 3/3 exited** |
| Explicit `Stop()` | `restarts` stayed 1; `start_failures` stayed 0 |
| Cleanup | no lab helper process; lab session absent; default session absent; `AegisAgent` service and agent PIDs 24512/2072 still Running |

Residuals and limits of this proof:

- The live test proves the package `Source`/`Supervisor`/parser path. The
  heartbeat payload wiring (`etw_start_failures`, `fim_watcher_errors`, budget
  and outbox counters) was completed after this run and is covered by unit
  tests in §12.4; the elevated helper gate was not repeated.
- Stale-session replacement was proven on the isolated lab session. The default
  production session name was not exercised against the active service.
- Launching the helper from a non-elevated Git Bash is stopped by the binary's
  `requireAdministrator` manifest before helper code (Git Bash exit 126,
  permission denied). The helper's internal exit 2 applies when a parent starts
  it with a filtered token (for example the service); that path was not re-run.
- Active-ETW CPU overhead, long-running load/buffer pressure, Windows Server,
  Linux auditd live, bare-metal eBPF live, install/upgrade/uninstall and the
  fleet end-to-end UI gate remain unexecuted.

### 12.4 Sensor counters and S6 wiring evidence — 2026-12-25

Code/test change (no Brain/frontend/Kraken; no frozen event-schema change and no
shared-contract ownership change; additive heartbeat sensor-object counters and
capability fields only; no live service or privilege use):

- `internal/agent/agent.go`: shared `admitSensorEvent`/`emitSensorEvent`/
  `emitSensorReport`; eBPF/auditd/module paths routed through the S6 budget and
  outbox/spool; sensor-only bootstrap creates budget/outbox before collectors;
  heartbeat/capabilities expose `etw_start_failures`, `fim_watcher_errors`,
  live `fim`, budget counters and `outbox_failed`; sensor-profile heartbeat uses
  `sensorState()`.
- `internal/agent/flow.go`: `NETWORK_FLOW` uses the same budget/outbox path in
  every profile that has an outbox, with budget enforcement on the direct
  fallback too.
- `internal/guard/budget/budget.go`: `Snapshot` includes `MaxBytes` for the
  heartbeat budget ceiling.
- Tests in `internal/agent/sensor_wiring_test.go` cover budget sampling/drop
  and logs, byte-axis budget, eBPF/auditd/module outbox payloads, encrypted
  spool failure/replay, corrupt-spool quarantine, sensor heartbeat payload,
  unified ETW/FIM heartbeat/capabilities, flow sender budget/outbox, and the
  no-outbox fallback.

Checks run on the Windows test host after the change (no live gate repeated):

| Check | Result |
|---|---|
| `go build ./...` (in `aegis-agent`) | exit 0 |
| `go test -count=1 ./internal/agent` | ok |
| `go test -count=1 ./internal/guard/budget` | ok |
| `go test -count=1 ./internal/guard/outbox` | ok |
| `go test -count=1 ./internal/guard/spool` | ok |
| `bash scripts/ws_check.sh s` | exit 0: `2 ok, 0 failed, 0 skipped` |
| `python aegis-ebpf/check-contract.py` | exit 0: `RESULT: ALL PASS` |
| `GOOS=linux go vet ./internal/agent ./internal/guard/budget ./internal/guard/outbox ./internal/guard/spool` | exit 0 |
| Linux test binaries (targeted agent tests plus budget/outbox/spool) under WSL Ubuntu | exit 0: 12 targeted agent tests PASS; budget, outbox and spool packages PASS |

Still blocked/coordinated: telemetry cap wire fields (`processes_total`,
`processes_truncated`, `flows_total`, `flows_truncated`) need the C5/Brain/UI
proposal in §12.5; `exit_code` and doc/schema drift need the C2 PR; live auditd
and bare-metal eBPF remain blocked by the WSL2/VM limits in §12.7, fleet E2E
was not run, and the Linux agent package lifecycle passed only in an isolated
overlay/chroot without systemd service/enrollment or Windows MSI coverage
(§12.7).

### 12.5 Telemetry 25/50 cap visibility contract — proposal only (2026-12-25)

Status: **proposed, not implemented; awaiting explicit Brain (WS-A) and Ember
(WS-U) sign-off (updated 2026-12-25)**. This is the precise handoff contract
for `processes_total`, `processes_truncated`, `flows_total`,
`flows_truncated` under C5. No production field, shared contract, Brain or
frontend file was changed by WS-S. Do not cite this section as evidence that
the wire fields exist: the acceptance tests below skip until the fields are
implemented. WS-S has no direct message channel to the other lanes, so this
section is the handoff record; the contract owner must relay and collect the
answers before implementation starts.

**Placement and types.** The four fields are optional additive top-level fields
of the `METRICS_REPORT` JSON payload, next to `processes` and `network_flows`.
They are not `EVENT_SCHEMA_V2` fields, not fields of the heartbeat `sensor`
object, and not capability fields. The canonical wire names are snake_case. The
proposed Go names on `telemetry.Snapshot` are `ProcessesTotal *int`,
`ProcessesTruncated *bool`, `FlowsTotal *int` and `FlowsTruncated *bool`, with
JSON tags `processes_total,omitempty`, `processes_truncated,omitempty`,
`flows_total,omitempty` and `flows_truncated,omitempty`. Pointers are deliberate:
a pair is present only when the corresponding enumeration succeeded. Omit the
pair when the list is omitted or the enumeration failed; never send `0`/`false`
for an unknown result.

| Wire field | JSON type | Presence | Meaning and invariant |
|---|---|---|---|
| `processes_total` | integer >= 0 | Present with `processes` when process enumeration succeeded; omitted when `processes` is omitted or process enumeration failed | Number of valid process records considered before the 25-entry cut. Unreadable or skipped records are not counted because they cannot be ranked or emitted. `len(processes) == min(processes_total, 25)`. This is not the OS PID count. |
| `processes_truncated` | boolean | Present with `processes_total`, omitted with it | True iff `processes_total > 25`; false when `processes_total <= 25`, including exactly 25. `len(processes) < processes_total` iff true. |
| `flows_total` | integer >= 0 | Present with `network_flows` when flow enumeration succeeded; omitted when `network_flows` is omitted or flow enumeration failed | Number of eligible flow records before the 50-entry cut: each gopsutil connection record with `Status == "ESTABLISHED"` and a non-empty remote IP, counted once per connection record. `len(network_flows) == min(flows_total, 50)`. It is **not** `active_connections`, which counts all inet sockets including non-established states and empty remote addresses. |
| `flows_truncated` | boolean | Present with `flows_total`, omitted with it | True iff `flows_total > 50`; false when `flows_total <= 50`, including exactly 50. `len(network_flows) < flows_total` iff true. |

The caps remain 25 processes and 50 flows; list ordering, element shapes, size
budget and `active_connections` semantics do not change.

**Presence by producer path (`internal/agent/agent.go`):**

| Path | Lists sent | Cap fields |
|---|---|---|
| Sensor profile, `sendTelemetry` | `processes` and `network_flows` always | Include each pair whose `Snapshot` field is known; omit an unknown pair. |
| Unified/endpoint, `sendGuardTelemetry` with `EndpointEnabled() == true` | `processes`, `users`, `network_flows`, `anomalies` | Include both pairs with the lists (subject to the same known-unknown rule). |
| Unified sensor-only or any path with `EndpointEnabled() == false` | Lists omitted | Omit all four fields; do not send `0`/`false`. |
| Old agent before implementation | Lists sent | All four absent. Consumers must show/keep "unknown", not "complete". |

**Enumeration and error semantics.** Successful enumeration with zero records
emits `total: 0`, `truncated: false` and an empty array. On Linux, if gopsutil
process enumeration fails, the existing `/proc` `processList` fallback supplies
the list and its pre-cap count; if gopsutil connection enumeration fails, only
the `/proc/net/tcp*` `establishedConnections()` fallback for `active_connections`
remains and `network_flows` stays `[]`, with the flow pair omitted as unknown.
The current collector returns a snapshot when some enrichment sources fail; the
pair omission is what prevents an empty list from looking like a complete zero.

**Consumer mapping required after C5 approval (consumer code inspected
read-only on 2026-12-25; not edited here):**

1. WS-A, `aegis-brain/app/api/schemas/common.py`: `EventSchema` uses
   `alias_generator=to_camel` with `populate_by_name=True`, so snake_case and
   camelCase input are both accepted, and Pydantic's default extra behavior
   drops unknown fields today. Add optional nullable fields
   `processes_total: Optional[int] = Field(None, ge=0)`,
   `processes_truncated: Optional[bool] = None`,
   `flows_total: Optional[int] = Field(None, ge=0)` and
   `flows_truncated: Optional[bool] = None` (camel aliases `processesTotal`,
   `processesTruncated`, `flowsTotal`, `flowsTruncated`). Do not make them
   required: old agents omit them.
2. WS-A, `aegis-brain/app/database/models.py` and
   `app/services/telemetry_service.py`: add four nullable `Telemetry` columns
   (Integer/Boolean, same names) through an additive reversible migration on
   top of current head `0033_agent_repoint_requests.py`. Copy the four payload
   values in `process_telemetry` and `process_system_metrics_batch`; also copy
   them in `app/services/redis_consumer.py::_process_telemetry` when that path
   stores a `Telemetry` row, so the optional Redis consumption path does not
   lose cap metadata. `_FAST_PATH_UNSAFE_FIELDS` needs no new entry for these
   scalars: an empty list with `total=0,truncated=false` may still take the
   fast path, and `process_system_metrics_batch` must persist the scalars
   there too. Keep NULL for old rows and for payloads where the pair is
   omitted.
3. WS-A, `aegis-brain/app/api/v1/telemetry.py::get_recent_telemetry`
   (`GET /api/v1/telemetry/recent`): `slim=true` currently omits the heavy
   `processes`/`users`/`network_flows` blobs. Expose the four nullable scalar
   fields in both full and `slim` rows, since they are small metadata and are
   needed by the dashboard; old rows serialize them as `null`.
4. WS-U / Ember, `frontend/src/services/api.ts` and
   `frontend/src/components/pages/DashboardOverview.tsx`: type the four fields
   as nullable (`number | null`, `boolean | null`; absent = unknown).
   `DashboardOverview.tsx` currently calls
   `/telemetry/recent?limit=600&slim=true` and maps only
   timestamp/hostname/agent_id/cpu_usage/ram_usage; it does not display a
   process/flow cap state today. When adding a cap indicator, derive it only
   from the four fields, not from `len(processes)`/`len(network_flows)`:
   `truncated=true` means e.g. "25 of 26 shown"; `truncated=false` means the
   count is complete; `null`/absent means "unknown". Do not label exactly 25
   or 50 as truncated without the boolean, and do not treat a slim row's
   omitted lists as evidence of truncation. `AlertsTable` process evidence is
   a different shape and must not be confused with `Telemetry.processes`.

**Compatibility, rollout and rollback.** The change is additive and optional.
An old Brain ignores the unknown fields (Pydantic default) and still ingests
the unchanged lists; a new Brain accepts old agents with absent fields and
stores NULL; an old frontend ignores the added JSON keys, and a new frontend
against an old Brain receives them absent/null and must show "unknown".
Rollout order: Brain schema/migration/API, then agent producer, then UI; agent
rollback removes the four fields and leaves the nullable columns/drop
migration reversible. There is no change to the frozen event schema, no
change to the 25/50 caps, and no new required field. C5 must be amended in
`docs/PLAN_5.0/CONTRACTS.md` by the contract owner before this is implemented.

**Prepared tests (committed with this proposal; not implementation proof):**

| Test / artefact | Current state | Covers |
|---|---|---|
| `aegis-agent/internal/telemetry/testdata/telemetry_cap_contract.json` + `telemetry_cap_contract_test.go` `TestTelemetryCapContractFixtures` | PASS | Shared valid/invalid wire vectors: 0, below cap, exact 25/50, 26/51, unknown empty, omitted lists; rejects negative/non-integer totals, non-boolean truncation, half pairs, wrong `min(total, cap)` lengths, false-negative/false-positive truncation and fields without lists. |
| `telemetry_cap_collector_test.go` `TestCollectorSnapshotListCaps` | PASS | Current collector lists are non-nil and bounded by 25/50; does not claim new fields. |
| `telemetry_cap_collector_test.go` `TestCollectorTelemetryCapWireContract` | SKIP (proposal not implemented); `AEGIS_TELEMETRY_CAP_CONTRACT_REQUIRED=1` makes it fail | Auto-activates when `Snapshot` JSON carries fields; validates pair presence, types, cap lengths and truncation against a real collector sample. |
| `internal/agent/telemetry_cap_contract_test.go` `TestTelemetryCapPayloadContract` | SKIP (proposal not implemented); same env gate | Auto-activates when Go fields exist; checks top-level placement in sensor and unified-full payloads, 25/50 list lengths, and omission in unified sensor-only. |

Required implementation acceptance suite (add in the owning PRs, not runnable
here yet): process boundaries 24/25/26 and flow boundaries 49/50/51; ordering
preserved after the cut; filter test where `LISTEN` and empty-remote sockets do
not count in `flows_total` while `active_connections` does; Linux `/proc`
process fallback and gopsutil failure omitting unknowns; agent JSON paths for
sensor/unified/endpoint; Brain `EventSchema` accept/reject, all insert paths,
recent API full/slim, and old payload compatibility; frontend rendering for
true/false/absent. **Coordination and open sign-off (2026-12-25):**

- **Brain / WS-A (PENDING):** confirm (a) the four names, optional nullable
  types and omission rule, (b) `Telemetry` columns through an additive
  migration and all insert paths (including Redis consumer), (c) `slim` API
  exposure with `null` for old rows. No Brain reply has been received; WS-S
  did not edit Brain.
- **Ember / WS-U (PENDING):** confirm nullable typing, "unknown" vs complete
  wording, use of the scalar fields instead of list lengths, and whether the
  dashboard should show cap state now or in a later UI change. No frontend
  reply has been received; WS-S did not edit frontend.
- **Cristian / contract owner (PENDING):** approve the C5 amendment in
  `docs/PLAN_5.0/CONTRACTS.md` before any implementation. No shared contract
  edit has been made by WS-S.

The four fields remain a proposal until all three confirmations exist; then
the owning lanes implement their parts and WS-S implements the Go producer
with the acceptance tests above.

### 12.6 Packaging and non-destructive verification — 2026-12-25

No build, install, upgrade, rollback, uninstall or test-signing touched the
active `AegisAgent` service or the shared stack. Temporary artifacts and the
locally installed WiX tool were kept under ignored `.tmp/` and removed after
verification.

| Check | Result |
|---|---|
| `bash scripts/ws_check.sh p` | Exit 1 **only** because of two pre-existing/environment conditions: `docs/AEGIS_5.0_ACTION_PLAN.md:3` (untracked pre-existing document, excluded from WS-S commits) links a missing `KRAKEN_5.0_ACTION_PLAN.md`; `docker compose -f docker-compose.yml config -q` needs deployment secrets. The other checks passed: `release-signing-tests ok`, `bash -n scripts/build-deb.sh`, `scripts/build-server-deb.sh`, `install.sh` ok. |
| Docs link scan | All docs links resolve except the same pre-existing untracked `docs/AEGIS_5.0_ACTION_PLAN.md:3`; no broken link from WS-S files. |
| Compose syntax with all required variables set to inert test values | `docker compose -f docker-compose.yml config -q` exit 0 (no services started). |
| `python -m pytest scripts/tests/test_server_packaging.py -q` | 17 passed. |
| `python scripts/release-bundle-selftest.py` | Exit 0: `[OK] release bundle contract: manifest, checksums and smoke test agree`. |
| `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_cli.ps1` | Passed in a temporary directory (`windows cli smoke PASS`); no server/data path touched. |
| Linux agent `.deb` build in WSL Ubuntu (non-destructive) | Cross-compiled Linux agent to `.tmp`, ran `scripts/build-deb.sh` with `VERSION=5.0.0-contractcheck`, `OUT_DIR` in WSL `/tmp`, default ephemeral test GPG key. Exit 0; `dpkg-deb --info` and `--contents` passed; `.asc` signature verified in the build script; `.sha256` checked OK; `.signing.json` mode `test`. Contents: binary, systemd unit, env example, maintainer scripts; no eBPF collector/object (not built in this tree). |
| Windows agent `.msi` build (unsigned, local temporary) | Installed WiX 5.0.2 into ignored `.tmp/wix5`; `scripts/build-msi.ps1 -Version 5.0.0 -OutDir .tmp/msi-check` exit 0; `.sha256` matched file and `.signing.json` reported `unsigned`/`NotSigned`. No `TestSign` or certificate-store change, no `msiexec` install/uninstall. |
| Sensor/agent checks after adding contract tests | `bash scripts/ws_check.sh s` exit 0 (`2 ok, 0 failed, 0 skipped`); `bash scripts/ws_check.sh g` exit 0 (`agent-tests ok`); `GOOS=linux GOARCH=amd64 go vet ./internal/telemetry ./internal/agent` exit 0. |

Packaging observations (WS-P coordination, not modified here): the default
`packaging.yml` agent jobs do not build or pass `aegis-etw.exe`, `aegis-collector`
or `aegis_exec.bpf.o`, so their artifacts omit those optional sensor helpers.
Also, on a Windows CRLF checkout `dpkg-deb --info` showed carriage returns in
the generated control fields, and the MSI `.sha256` sidecar written by Windows
PowerShell ends in CRLF; the builds still passed. These are recorded for the
packaging owner; no WS-P file was changed. Install/upgrade/rollback/uninstall
and the sensor live/lifecycle gates in §12.2 were re-tested for WSL/VM
availability in §12.7: the Linux agent package lifecycle passed in an isolated
overlay/chroot; live auditd, live eBPF and Windows lifecycle remain blocked.

### 12.7 Privileged WSL/VM gate attempts and isolated lifecycle — 2026-12-25

Raw excerpts: [`raw/wsl-privileged-2026-12-25.txt`](raw/wsl-privileged-2026-12-25.txt).
No push, merge, tag, deploy, shared-stack change, Docker `--privileged` run or
Windows host service change was performed. No Brain/frontend/Kraken or shared
contract file was changed; the telemetry cap fields remain the proposal in
§12.5.

#### Target verification before privileged tests

- **WSL Ubuntu (used).** `wsl.exe -l -v` shows `Ubuntu` (Running, v2) and
  `docker-desktop` (Running, v2); `kali-linux` is Stopped. Ubuntu is 24.04.3
  LTS on `6.6.87.2-microsoft-standard-WSL2` x86_64, systemd PID 1 but
  `/run/systemd/system` absent (`systemctl` offline/no bus). `wsl.exe -u root`
  gives `uid=0` with `CapPrm/CapEff/CapBnd=000001ffffffffff` (includes
  CAP_AUDIT_CONTROL, CAP_BPF, CAP_PERFMON), Seccomp 2, initial user namespace,
  in distro PID namespace `pid:[4026534097]` (not the initial PID namespace).
  `/proc/config.gz` has `CONFIG_AUDIT=y`, `CONFIG_AUDITSYSCALL=y`,
  `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y`,
  `CONFIG_KPROBES=y`, `CONFIG_KPROBE_EVENTS=y`, `CONFIG_TRACEPOINTS=y`,
  `CONFIG_FTRACE=y`; `/sys/kernel/btf/vmlinux` is present;
  `unprivileged_bpf_disabled=2`, `perf_event_paranoid=2`.
- **Isolation check.** Ubuntu has no Aegis process and no Docker daemon/socket.
  The active Windows `AegisAgent` service and Docker Desktop stacks (including
  `aegis-w3`, `aegis` and other lanes' `aegisfe-e2e-*`/`brainv5-verify-*`) were
  not touched. Ubuntu already had installed 4.3.0 packages (`aegis`,
  `aegis-agent`, `aegis-suite`, `kraken`) and `/etc/aegis/*.env`; tests did not
  modify them (version and binary SHA-256 verified before/after). Because
  `docker-desktop` shares the WSL2 kernel with Ubuntu, no `wsl --shutdown` or
  distro termination was issued.
- **Windows VM (not available).** VirtualBox 7.2.4 `list vms` reports all four
  registered machines as `<inaccessible>`; `showvminfo aegis-gate-vb` returns
  `VBOX_E_OBJECT_NOT_FOUND` (`Could not find a registered machine named
  'aegis-gate-vb'`). `C:\Users\ilysm\VirtualBox VMs\aegis-gate-vb` contains
  only an empty `Logs` directory; no `.vbox`, `.vdi`, `.vmdk`, `.vhd`, `.vhdx`
  or Windows image exists under VirtualBox VMs or the checked Downloads/
  Documents/Desktop trees. `VBoxManage list hdds` is empty; `vmrun` and
  `qemu-system-x86_64` are absent; the host is Windows 11 Home (no `vmms`
  service; the optional-feature query needs elevation). The Windows host itself
  is not a target: `AegisAgent` was Running before and after.

#### Linux auditd live — blocked by WSL2 PID-namespace restriction

Prerequisites: WSL Ubuntu above; `auditd` absent before the test; kernel audit
flags and root capabilities present. Commands (root):

```text
apt-get install -y --no-install-recommends auditd
# installed 1:3.1.2-2.1ubuntu0.1; added libauparse0t64; upgraded libaudit1/
# libaudit-common from 1:3.1.2-2.1build1.1 to 1:3.1.2-2.1ubuntu0.1
auditctl -s
# exit 255: Error sending status request (Operation not permitted)
auditctl -a always,exit -F arch=b64 -S execve -k aegis_exec
# exit 255: Error sending add rule data request (Operation not permitted)
auditd -f
# exit 1: Error sending status request (Operation not permitted)
#         Error sending enable request (Operation not permitted)
#         Unable to set initial audit startup state to 'enable', exiting
```

Result/cause: `auditctl` and `auditd` cannot send audit control messages. The
distro runs in a non-initial PID namespace; Linux `audit_netlink_ok()` returns
`-EPERM` for control messages when `task_active_pid_ns(current) !=
&init_pid_ns`. Root, CAP_AUDIT_CONTROL and `CONFIG_AUDIT=y` do not bypass this
check. systemd is also offline (`/run/systemd/system` absent). No rule was loaded
and no `/var/log/audit/audit.log` was produced.

Cleanup: purged `auditd` and `libauparse0t64`; no auditd process, `/etc/audit`,
`/var/log/audit` or `auditctl` remains. Cleanup restored `libaudit1` and
`libaudit-common` to the available `1:3.1.2-2.1build1`; the original
`1:3.1.2-2.1build1.1` is no longer in the configured apt indices, so this small
package-version delta remains.

Not proven: real auditd record parsing, log rotation, partial-line handling and
`degraded:missing-exe` through a live daemon; those stay covered only by Go unit
tests. A Linux host/VM where auditd runs in the initial PID namespace is still
required.

#### eBPF live — build PASS, live attach blocked by WSL kernel ftrace state

Prerequisites: same WSL root; `clang 18.1.3`, `gcc 13.3.0`, `make 4.3`,
`libbpf1 1.3.0`; `bpftool` extracted from the `linux-tools-6.8.0-155` package
into `/tmp` because `/usr/sbin/bpftool` cannot resolve the WSL kernel flavour (no
system package was installed); BTF present; tracefs initially unmounted.

Commands: copied the current checkout `aegis-ebpf/` to a temporary `/tmp` tree
(the pre-existing `/src` symlink was left untouched), generated `vmlinux.h` from
`/sys/kernel/btf/vmlinux`, ran `make`, then ran the repository `test-ebpf.sh`
and `bench.sh 50` with only their `cd /src` changed to the temp path.

Result: `make` exit 0; artifacts `aegis_exec.bpf.o` 777,880 B SHA-256
`8e6364eedc84c216501bc2ed80ebfeff4882114ff359fc507ae39800c72d964e` and
`aegis-collector` 17,384 B SHA-256
`0587ae7e1ffeabb0b5dbeb4f6a242c9919495990791715a9ee9245d0c1ab6479`.
`test-ebpf.sh` produced no output; `bench.sh 50` logged `baseline: 31ms for 50
exec` then stopped after `--- sensor active ---`. Both collectors never reached
listening, and their output logs/JSONL were 0 bytes. They were in unkillable `D`
state:

- PID 5433 (`test-ebpf.sh`), wchan `ftrace_set_hash`, stack `perf_event_open` ->
  `perf_trace_event_init` -> `kprobe_register` -> `enable_kprobe` ->
  `ftrace_set_hash`.
- PID 5500 (`bench.sh`), wchan `perf_trace_init`, stack `perf_event_open` ->
  `perf_trace_event_init` -> `perf_trace_init`.
- A read-only probe process (PID 5160, `grep ... /proc/sys/kernel/*`, started
  before both collectors) was already blocked in `ftrace_enable_sysctl` while
  reading `/proc/sys/kernel/ftrace_enabled`; dmesg also showed
  `tasks_rcu_exit_srcu_stall` messages before the runs. `kill -9` did not clear
  the `D` processes.

The gate outcomes (`EBPF_TEST_PASS`, 50/50 created/exited burst,
`127.0.0.1:18923` connections, parity with auditd) were not produced.

Cleanup: removed `/tmp` build/evidence files, `/tmp/ev*.jsonl` and collector
logs; the pre-existing `/src` symlink and `/tmp` files were untouched. Tracefs
remains mounted at `/sys/kernel/tracing` and PIDs 5160/5433/5500 remain in `D`
state. Clearing them needs a WSL2 kernel/VM restart, not run because
`docker-desktop` shares that kernel with the active shared stack. This is a
kernel-level block, not a source or compile defect.

Not proven: live eBPF load/attach, 50/50 burst, TCP connection capture, auditd
parity or bare-metal behaviour; only the current-commit build passed.

#### Linux agent package lifecycle — PASS in isolated overlay/chroot

Target/preconditions: WSL Ubuntu already has Aegis 4.3.0 installed; to avoid
modifying it, a private tmpfs-backed overlay (`lowerdir=/`, tmpfs upper/work)
and chroot at `/tmp/aegis-life/root` were used, with `/dev` bind-mounted. The
chroot saw the existing dpkg 4.3.0 state in the read-only lower layer and had no
running systemd (`/run/systemd/system` absent).

Build: two Linux binaries from current HEAD `c2bd1cf` (Go 1.27.4,
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`) with versions `5.0.0-wslprev`
(SHA-256 `cd2778e5fb2b97a49bf134688c203bcb5daacdaa693cba424c6e7afa6310bc55`) and
`5.0.0-wslnext`
(SHA-256 `9736d8bdac1d201f28b55747b47a16b99ff29b30346ed8b3e1d7e529614d0e49`).
`scripts/build-deb.sh` ran in test signing mode with ephemeral GPG keys; `.asc`
verified in the script and `.signing.json` mode `test`. `.deb` SHA-256:
prev `1766584f8294e185b782c4774eb86b260e357325eb200ccb963323b638ca1ffb`,
next `928c53f481261b96846026794327f055f90b886e053230df59a58bc24060d8ce`.

Commands (inside chroot): `dpkg -i prev` over the 4.3.0 state -> `dpkg -i next`
-> `dpkg -i prev` (rollback) -> `dpkg -r aegis-agent` -> `dpkg -P aegis-agent`,
with sentinels for `/var/lib/aegis-agent/operator-sentinel` (mode 600),
`token.json`, `device.key`, `device.crt`, `/etc/aegis-agent/operator.env` and the
pre-existing `/etc/aegis/server.env`.

Result: all checks passed (`failures=0`, `LIFECYCLE_PASS`): binary version/hash
matched at each step; state, identity and operator config were preserved across
install, upgrade and rollback; dirs were 0700/0750; `dpkg -r` removed binary,
unit and packaged env example while keeping agent state/identity and operator
env; `dpkg -P` removed `/var/lib/aegis-agent` and kept unowned
`/etc/aegis-agent/operator.env` and `/etc/aegis/server.env` byte-identical. The
host WSL stayed at `aegis-agent 4.3.0` with binary SHA-256
`c6ef341377e023ca0a5bd5d42932763dee2b578fd4536aba47470b0291d74258` and an empty
`/var/lib/aegis-agent`.

Cleanup: overlay and tmpfs were unmounted by the script trap; `/tmp/aegis-life`
was removed and verified absent; no host package changed.

Not proven: systemd enable/start/service health, first boot, enrollment/mTLS,
install on a truly clean system (the chroot inherited 4.3.0), upgrade from a
published 4.3.0 asset (test packages were built from this commit), server
package lifecycle (existing `consumption.md`/`kraken-package.md` evidence uses
fresh containers with stub `systemctl`/`docker`) or Windows MSI lifecycle.

#### Windows lifecycle, ETW and fleet E2E

- Windows install/upgrade/rollback/uninstall: **blocked** — no usable Windows
  VM (see target verification); the active host `AegisAgent` service was not
  stopped/started and no `msiexec` command ran. The unsigned MSI build check in
  §12.6 is the only Windows package evidence.
- Windows ETW live was not repeated (prior PASS in §12.3).
- Fleet E2E was not run: other lanes' isolated stacks were active
  (`aegisfe-e2e-*`, `brainv5-verify-*`) and were not touched; no own isolated
  stack/UI contract integration was available. The telemetry 25/50 fields remain
  proposed only (§12.5).

### 12.8 Final sensor-lane audit — 2026-12-25

Scope: final static and targeted test audit of the sensor/agent lane on
`feat/sensors` through commit `e199ec7`, followed by local atomic commits.
No privileged live test, no WSL/D-state/`tracefs` operation, no service or
shared-stack restart and no push/merge/tag/deploy were performed. No Brain,
frontend, Kraken or shared Brain/frontend contract was changed. The telemetry
25/50 fields remain a proposal only (§12.5).

#### Defects fixed in this audit

| Commit | Area | Defect | Tests |
|---|---|---|---|
| `4027fdb` | `internal/guard/outbox` | Partial batch fallback re-sent events already delivered; single `404`/`405`/`501` were retried as transient; a `413` batch response did not fall back to single events; buffered events were lost when `Run` was cancelled during shutdown. | `TestBatchFallbackPartialFailureDoesNotResendDelivered`, `TestSpoolReplayPartialFallbackKeepsOnlyUndelivered`, `TestSingleNotFoundIsPermanentDuringReplay`, `TestBatchTooLargeFallsBackToSingles`, `TestRunPersistsBufferedEventsOnCancel` — all failed before the fix and pass after it. |
| `d02e5f2` | `internal/guard/budget` | `Snapshot` and `Dropped` kept counters from an expired rate window because only `Admit` rolled the window. | `TestSnapshotAndDroppedExpireWithWindow` — failed before the fix, passes after. |
| `a4a7cc4` | `internal/kernel` | `SeenCache` was unbounded and pruned expired keys before checking whether the arriving key was already a duplicate. | `TestSeenCacheStaysBounded` — failed before the fix (200 keys with max 16), passes after. |
| `feee650` | `internal/agent` | An eBPF collector line larger than 1 MiB made `streamEBPF` deadlock while sending on the scanner channel; flow-table startup could race with guard collectors and a flow-loop summary update could replace a concurrent sensor failure field. | `TestStreamEBPFStopsCollectorWhenScannerFails` — failed before the fix with a 4 MiB helper line, passes after. `TestFlowStartupPreservesSensorFailureSummary` added; `go test -race ./internal/agent` passes. |
| `0a1749f` | `internal/guard/fim` | Directory events were hidden when a single-file watch covered the same directory; `baselineBytes` was tracked but `MaxBaselineBytes` was not enforced while adding baseline files. | `TestFIMDirectoryEventsNotHiddenBySingleFileWatch` — failed before the fix, passes after. `TestFIMBaselineStopsAtByteLimit` added and passes. |
| `0596d5c` | `internal/guard/spool` | `Replace` ignored write/`Sync`/`Close` errors on the temporary file before renaming it over the spool. | Existing spool round-trip, corruption and capacity tests pass. |
| `e199ec7` | Linux packaging env example + `aegis-ebpf/README.md` | The example used legacy `NODETRACE_EBPF*` names that the agent does not read; added the active `AEGIS_AUDITD`/`AEGIS_AUDIT_LOG` examples. | `TestLinuxEnvExampleUsesActiveVariableNames` — failed before the fix, passes after. |

#### Checks executed

| Command | Result |
|---|---|
| Targeted regression run `go test ./internal/guard/outbox ./internal/guard/budget ./internal/kernel ./internal/config ./internal/guard/fim ./internal/agent -run 'Test(BatchFallbackPartialFailureDoesNotResendDelivered|SpoolReplayPartialFallbackKeepsOnlyUndelivered|SingleNotFoundIsPermanentDuringReplay|BatchTooLargeFallsBackToSingles|RunPersistsBufferedEventsOnCancel|SnapshotAndDroppedExpireWithWindow|SeenCacheStaysBounded|LinuxEnvExampleUsesActiveVariableNames|FIMDirectoryEventsNotHiddenBySingleFileWatch|StreamEBPFStopsCollectorWhenScannerFails)$' -count=1 -v -timeout 120s` | Exit 0; 10/10 passed. |
| Added-test run `go test ./internal/guard/fim ./internal/guard/spool ./internal/agent -run 'Test(FIMBaselineStopsAtByteLimit|FIMDirectoryEventsNotHiddenBySingleFileWatch|FlowStartupPreservesSensorFailureSummary|Spool.*|Outbox.*)$' -count=1 -v -timeout 120s` | Exit 0; 3 new tests plus existing spool tests passed. |
| Full touched packages `go test ./internal/guard/outbox ./internal/guard/budget ./internal/kernel ./internal/config ./internal/guard/fim ./internal/guard/spool ./internal/agent -count=1 -timeout 180s` | Exit 0. |
| Race detector `go test -race` on the seven touched packages above | Exit 0. |
| Cross-build `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` in `aegis-agent` | Exit 0. |
| `bash scripts/ws_check.sh s` | Exit 0: `2 ok, 0 failed, 0 skipped` (`sensors`, `schema-doc`). |
| `bash scripts/ws_check.sh g` | Exit 0: `1 ok, 0 failed, 0 skipped` (`agent-tests`). |
| `bash scripts/ws_check.sh r` | Exit 0: `2 ok, 0 failed, 0 skipped` (`agent-tests`, `flow-guard`). |
| `bash scripts/ws_check.sh d` | Exit 1 **only** for pre-existing untracked `docs/AEGIS_5.0_ACTION_PLAN.md:3` linking missing `KRAKEN_5.0_ACTION_PLAN.md`; no broken link from WS-S files. |
| `git diff --check` | Exit 0. |
| `bash -n scripts/build-deb.sh` and `bash -n install.sh` | Exit 0 both. |

Skipped/not re-run: privileged eBPF attach, live auditd, live ETW/Windows
lifecycle, Fleet E2E, and the WSL chroot package lifecycle are unchanged from
§12.3 and §12.7 and were not repeated. The optional helper packaging and
Windows MSI builds in §12.6 were not rebuilt after the env-example text fix;
the env-example guard test above covers the renamed keys.

#### Residual limits and requested gates

- **Live gates remain blocked as recorded in §12.7.** WSL still has PID 5160
  (`ftrace_enable_sysctl`), 5433 (`ftrace_set_hash`) and 5500
  (`perf_trace_init`) in D-state with `tracefs` mounted; auditd cannot send
  audit netlink control messages from WSL2's non-initial PID namespace; no
  usable Windows VM or own Fleet E2E stack exists. eBPF live, auditd live,
  Windows MSI lifecycle and Fleet E2E must not be called passed.
- **eBPF runtime limits.** The C probes ignore a failed
  `bpf_ringbuf_reserve` without a drop counter, so ring-buffer-full losses are
  not observable from userspace. `aegis-collector` exits after a ring-buffer
  poll error without an explicit error summary. A collector that dies at
  runtime produces the agent's fallback declaration, but the same run does not
  start the auditd tailer as a replacement.
- **Auditd parser limits.** The syscall filter covers x86_64 `execve` (59),
  `execveat` (322) and textual names only; aarch64/compat-32 syscall numbers
  are not mapped. Real daemon parsing, rotation and partial-line behaviour are
  still unit-test-only until an initial-PID-namespace Linux host/VM is used.
- **Flow resolver log limits.** `pollResolverLog` tracks a byte offset, not the
  file inode, and stops on a line over 64 KiB without advancing past it; a
  rotation to a larger file or one oversized line can skip/stall later DNS
  correlations. This is a WS-R boundary observation and was not changed here.
- **Outbox backpressure.** Flush runs synchronously; under a sustained Brain
  outage the in-memory buffer can fill and drop its oldest events (counted in
  `outbox_dropped`) even when the spool has free space. Spool replay reads and
  rewrites the whole bounded file (50 MiB cap) per flush. These are accepted
  bounded-memory/latency trade-offs, visible in heartbeat counters.
- **Packaging observations (WS-P).** The default `packaging.yml` agent jobs do
  not build/pass `aegis-etw.exe`, `aegis-collector` or `aegis_exec.bpf.o`; the
  Linux package `Depends` lists only `ca-certificates` even when an optional
  collector requiring `libbpf1` is bundled; CRLF control fields and MSI sidecar
  were previously observed on Windows checkouts. No WS-P file was changed for
  these items.
- **Spool and secrets.** Spool records are AES-GCM encrypted with a key derived
  from the device token, written with file mode `0600` in a `0700` directory
  (subject to umask), and decryption failures are quarantined as `.corrupt`
  instead of deleted. Key rotation on token change is not implemented; no new
  secret is logged by the changes in this audit.

### 12.9 §12.8 residual fixes and checks — 2026-12-25

Scope: sensor-owner cleanup on `feat/sensors` after `52c3c85`, in seven local
atomic commits. No Brain/frontend/Kraken/shared-contract edit, no push, merge,
tag or deploy, no host install/lifecycle, no shared-stack change and no
privileged WSL eBPF/auditd test was run. `docs/PLAN_5.0/STATUS.md`,
`docs/AEGIS_5.0_ACTION_PLAN.md` and `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md`
were excluded from staging; the telemetry 25/50 fields remain the proposal in
§12.5 and are not implemented.

#### Fixes

| Commit | Area | Defect fixed | Regression tests |
|---|---|---|---|
| `fc5dcd4` | `internal/guard/fim` | `handle` called `addTree` while holding `m.mu`, deadlocking the FIM loop on a new directory under a recursive watch; baseline byte accounting could exceed the caps after rewrites/deletes. | `TestFIMRecursiveNewDirectoryDoesNotDeadlock`, `TestFIMBaselineStaysWithinCapsAfterChanges`; existing FIM tests pass. |
| `8a877a7` | `internal/guard/spool` | Replay had to load the whole spool and rewrite it for each batch. Added bounded `ReadFirst(limit)` and streaming `RemovePrefix(count)`; corrupt/short framing is rejected. | `TestSpoolReadFirstAndRemovePrefix`, `TestSpoolRemovePrefixRejectsCorruptOrShortFile`; existing spool tests pass. |
| `b628717` | `internal/guard/outbox` | A full in-memory buffer dropped the oldest event even when the encrypted spool had room; replay loaded and rewrote the whole spool. Overflow now spills to the spool, and replay drains one bounded batch at a time while preserving concurrent appends. | `TestBufferOverflowSpillsToSpoolInsteadOfDropping`, `TestBufferOverflowDropsWhenSpoolIsFull`; existing outbox tests pass. |
| `26f85c8` | `internal/kernel` | Audit exec filtering used x86_64 numbers only; a runtime fallback had no way to skip historical audit lines. Added per-arch syscall maps (x86_64, i386, aarch64, arm EABI, textual names), legacy arch-less fallback and `AuditdTailer.SeekEnd()`. | `TestParseAuditExecSyscallNumbersByArchitecture`, `TestAuditdTailerSeekEndSkipsExistingHistory`; existing kernel tests pass. |
| `d872ba0` | `internal/agent` | An eBPF failure declared the degradation but did not start auditd until restart. When `AEGIS_AUDITD` is enabled, the same run now starts one auditd tailer at the current end of the log and updates the summary. | `TestStreamEBPFFailureStartsAuditdFallbackSameRun`; existing agent tests pass. |
| `7321bf3` | `aegis-ebpf` | Failed `bpf_ringbuf_reserve` calls were silent; the collector had no final summary and returned 0 after poll errors. Probes increment a per-CPU `drop_count` map; the collector logs rate-limited drops, prints `summary events=... dropped=... exit=...`, closes the object and exits 1 on poll errors. | Static contract check plus non-privileged compile check (see below); no live attach/run. |
| `388d155` | `scripts/build-deb.sh`, `scripts/build-msi.ps1` | Windows CRLF leaked into the Debian `control` file; `libbpf1` was missing when the bundled collector was present; MSI sidecars used CRLF. Control is normalized, `Depends` adds `libbpf1` only with the collector, and both sidecars are written with LF. | Build-helper stub checks (see below); no install lifecycle. |

#### Checks executed

| Check | Result |
|---|---|
| `go test ./internal/guard/fim ./internal/guard/spool ./internal/guard/outbox ./internal/kernel ./internal/agent -count=1 -timeout 180s` | Exit 0; all five packages `ok`. |
| `go test -race` on the same five packages | Exit 0; all five packages `ok`. |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` and `go vet` on the five touched packages | Exit 0 both. |
| `python aegis-ebpf/check-contract.py` | Exit 0: `RESULT: ALL PASS`. |
| `bash scripts/ws_check.sh s`, `g`, `r` | Exit 0: `2 ok`, `1 ok`, `2 ok` respectively; 0 failed, 0 skipped. |
| eBPF/collector non-privileged compile check in WSL (temp copy, no load/attach/perf run) | Exit 0: `clang -target bpf` produced `aegis_exec.bpf.o` and `cc -lbpf -lelf -lz` linked `aegis-collector`. WSL's installed `bpftool` wrapper exits 2 for kernel `6.6.87.2-microsoft`, so a minimal stub `vmlinux.h` with only the referenced structs/types was used; this is a syntax/map/helper compile check, not a BTF verifier load. |
| Debian packaging helper check with stub `dpkg-deb`, dummy agent and `SKIP_SIGN=1` | Exit 0: control file has LF only; with collector `Depends: ca-certificates, libbpf1`, without collector `Depends: ca-certificates`; `bash -n scripts/build-deb.sh` exit 0. Real `dpkg-deb` build/lifecycle not rerun. |
| MSI helper check with stub `wix.exe`, dummy agent, unsigned mode | Exit 0: PowerShell parse passed; `.sha256` and `.signing.json` have LF only, digest matches, signing JSON reports `unsigned` with the same digest. Real WiX MSI build and Windows lifecycle not run. |
| `python -m pytest scripts/tests/test_server_packaging.py -q` | 17 passed. |
| `git diff --check` | Exit 0. |

Skipped / not claimed: live eBPF attach and drop-counter observation (WSL still has the D-state processes and mounted `tracefs` from §12.7; not touched), live auditd parsing and fallback with a real daemon (WSL2 non-initial PID namespace EPERM), Windows MSI install/upgrade/rollback/uninstall (no VM; host `AegisAgent` not touched), Fleet E2E, real Debian build with `dpkg-deb`, and the four telemetry cap fields. The contract tests for the 25/50 fields remain SKIP until Brain/Ember/contract sign-off and implementation.

#### Residual limits and requested gates after §12.9

- **Still blocked live gates:** eBPF live, auditd live, Windows MSI lifecycle and Fleet E2E remain unproven for the reasons in §12.7. The collector compile check does not prove the kernel verifier accepts the object or that drops are counted live; the agent fallback test uses the fake collector and a temporary audit log, not a real auditd daemon.
- **Outbox/spool residuals:** overflow spill and bounded replay are fixed, but `Flush` is still synchronous and spilling does an fsync while the outbox lock is held; `RemovePrefix` still copies the remaining spool per batch (memory bounded, I/O grows with the tail), and spool key rotation on token change is still not implemented. At-least-once delivery remains the contract if a spool rewrite fails after a batch was delivered.
- **Packaging residuals:** the scripts now produce LF control/sidecar files and conditional `libbpf1`, but the default `packaging.yml` agent jobs still do not build or pass `aegis-etw.exe`, `aegis-collector` or `aegis_exec.bpf.o`; changing the workflow is WS-P/gatekeeper territory and was not done. Real `dpkg-deb` and WiX builds were not rerun; the WSL package lifecycle in §12.7 remains the only Linux lifecycle evidence.
- **WS-R boundary:** `internal/flow` (`pollResolverLog` inode tracking and >64 KiB line handling) was not changed; it remains a WS-R-owned limit.
- **Telemetry 25/50 proposal:** §12.5 now records the inspected Brain/frontend paths and explicit PENDING confirmations for Brain/WS-A, Ember/WS-U and the C5 contract owner. Until those replies exist, the four fields are only a proposal; WS-S will not add shared fields or modify Brain/frontend/Kraken.

### 12.10 §12.9 sensor-side residual fixes, measurements and packaging handoff — 2026-12-25

Scope: sensor-owned work on `feat/sensors` after `89d41c4`, in five local
atomic commits, plus this documentation commit. `internal/flow` was changed
only as explicitly requested: the DNS resolver-log reader moved into a
cross-platform, testable tailer in `internal/flow`. No Brain/frontend/Kraken or
shared telemetry-contract change, no staging of
`docs/PLAN_5.0/STATUS.md`, `docs/AEGIS_5.0_ACTION_PLAN.md` or
`docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md`, no push/merge/tag/deploy, no
host/stack change and no privileged live WSL eBPF or auditd test were
performed. `.github/workflows/**` was not modified
(`git diff 89d41c4..HEAD -- .github/workflows` is empty). The telemetry 25/50
fields remain the proposal in §12.5 and are not implemented.

#### Fixes

| Commit | Area | Fix | Regression tests |
|---|---|---|---|
| `37b33e8` | `internal/flow`, `internal/agent` | Resolver-log tailing now opens the file and keeps `os.FileInfo` + offset; it resets on inode replacement (`os.SameFile`) or truncation, advances only past complete newline-terminated lines, and discards lines over `ResolverLogMaxLineBytes` (64 KiB) as a unit while still parsing following lines. The Linux agent delegates to `flow.TailResolverLog` and logs skipped oversized lines at debug level. | `TestTailResolverLogSkipsOversizedLineAndParsesFollowingLines`, `TestTailResolverLogWaitsForCompleteLineWithoutDuplicates`, `TestTailResolverLogRotatesToLargerFileAndResetAfterTruncate`. |
| `8d21352` | `internal/guard/spool` | Added AES-GCM key rotation (`RotateKey`) from the old device credential to the new one: streams records through a temp file in the same directory, fsyncs, renames atomically, and only then activates the new key; empty key, old-key authentication failure, corruption, `ErrFull` or I/O error leave the file and active key unchanged (fail-closed). A missing or empty spool only updates the active key. Added `AppendBatch` (one write + one fsync) and `ReadBatch`; `RemovePrefix` now scans with a buffered reader instead of per-record seeks. | `TestSpoolRotateKeyOldNewAndFailClosed`, `TestSpoolRotateKeyWrongKeyOrCorruptFailsClosed`, `TestSpoolAppendBatchAndPartialFull`; existing spool tests pass. |
| `9570313` | `internal/guard/outbox` | Overflow spill sends chunks through `AppendBatch` (max 64 records per spill, performed outside `o.mu` while serialized by `spillMu`) instead of one fsync per event; replay reads bounded batches with `ReadBatch` and removes the consumed prefix once per pass instead of rewriting the tail per batch. At-least-once semantics are documented explicitly: if prefix removal/rewrite fails after a batch was delivered, those records stay queued and can be sent again on the next pass; duplicates are possible, but delivered events are not silently lost. | `TestTransientBatchSpoolsWithOneAppendBatch`, `TestReplayRemovesConsumedPrefixOncePerPass`, `TestOverflowSpillReleasesBufferLockDuringFsync`; existing outbox tests pass. |
| `58428ca` | `internal/agent` | Signed repoint rotates the queued spool from the old device secret to the new enrolled secret before `pending.Commit`; if rotation fails, identity rollback runs and the repoint stays pending for retry; if commit fails after rotation, the spool is rotated back before identity rollback. No secret is logged or written in clear. | `TestEnsureIdentityRotatesSpoolKeyOnRepoint`, `TestEnsureIdentityRotationFailureRollsBackRepoint`; existing repoint tests pass. |
| `6500158` | `scripts/build-deb.sh`, Debian `control`, helper tests | Debian control template now declares `ca-certificates, libbpf1, libelf1, zlib1g`; the build keeps all four when the bundled collector is present and narrows to `ca-certificates` when it is absent; adds the exact CRLF normalization `sed -i 's/\r$//' "$STAGE/DEBIAN/control"` expected by the packaging-ci contract. Added static helper contract tests matching local script/template/MSI artifact names and sidecar LF behavior. | `scripts/tests/test_agent_packaging_helpers.py` (4 tests) plus `test_server_packaging.py` (17 tests): 21 passed. |

#### Spool fsync/replay measurements

Measured on this Windows host with a temporary `internal/guard/spool` test in a
temporary directory (removed after measurement; single run, indicative only,
not a benchmark guarantee):

| Workload | Before (§12.9 code) | After |
|---|---|---|
| Append 50 records of 256 bytes | 50 × `Append` = 50 fsyncs: `76.4956ms` (`1.529912ms/record`) | one `AppendBatch(50)` = 1 fsync: `6.6767ms` |
| Replay 500 records (~900-byte payloads) | 5 × `ReadFirst(100)` + 5 × `RemovePrefix(100)`: `24.1636ms` | 5 × `ReadBatch(100)` + one `RemovePrefix(500)`: `4.6314ms` |

The batch path also measured `10.303ms` for appending those 500 records in one
`AppendBatch` (one fsync plus encryption). The gain comes from replacing
per-record/per-batch fsyncs and tail copies, not from changing AES-GCM.
Remaining limit: `Flush` is still synchronous, a batch spill still takes one
fsync on the calling goroutine while `spillMu` serializes spills, and
`ReadBatch` opens the file per call (bounded memory, not zero-copy I/O).

#### Checks executed

| Check | Result |
|---|---|
| `go test ./internal/flow ./internal/guard/spool ./internal/guard/outbox ./internal/agent -count=1 -timeout 180s` | PASS (exit 0; all four packages `ok`). |
| `go test -race ./internal/flow ./internal/guard/spool ./internal/guard/outbox ./internal/agent -count=1 -timeout 240s` | PASS (exit 0). |
| `go vet` on the same four packages; `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` and Linux `go vet` on the same four packages | PASS (exit 0 each; includes Linux `flow_linux.go`). |
| `python -m pytest scripts/tests/test_agent_packaging_helpers.py scripts/tests/test_server_packaging.py -q` | PASS: 21 passed. |
| `python aegis-ebpf/check-contract.py` | PASS: `RESULT: ALL PASS`. |
| Debian helper stub check (`dpkg-deb`, dummy agent, `SKIP_SIGN=1`, with and without collector) and `bash -n scripts/build-deb.sh` | PASS: collector `Depends: ca-certificates, libbpf1, libelf1, zlib1g`; no collector `Depends: ca-certificates`; CRLF-free control. |
| `bash scripts/ws_check.sh s`, `g`, `r` | PASS (exit 0; `2 ok`, `1 ok`, `2 ok`; 0 failed, 0 skipped). |
| `bash scripts/ws_check.sh d` | FAIL (exit 1) only on pre-existing untracked excluded `docs/AEGIS_5.0_ACTION_PLAN.md:3` linking missing `KRAKEN_5.0_ACTION_PLAN.md`; no broken link from touched files. |
| `git diff --check`; `git diff 89d41c4..HEAD -- .github/workflows` | PASS (exit 0; workflow diff empty). |

#### Packaging handoff to `feat/packaging-ci` (`ab15b38`)

No workflow edit was made from `feat/sensors`. Compatibility check against the
packaging-ci branch's artifact layout and static contract:

- Names/paths now match: `aegis-ebpf/aegis-collector`, `aegis-ebpf/aegis_exec.bpf.o`
  and `aegis-ebpf/aegis-etw.exe` are the defaults consumed by `build-deb.sh` /
  `build-msi.ps1`; the MSI accepts `-EtwSource` and `aegis-agent.wxs` installs
  it under `INSTALLFOLDER` `Aegis` (`Program Files\Aegis\aegis-etw.exe`), matching
  the workflow install check.
- `aegis-agent/packaging/linux/DEBIAN/control` now contains exactly the four
  `Depends` expected by packaging-ci; `scripts/build-deb.sh` contains the exact
  `sed -i 's/\r$//' "$STAGE/DEBIAN/control"` line and produces four deps when
  the workflow stages the collector/object. `scripts/build-msi.ps1` writes both
  `.sha256` and `.signing.json` with LF (packaging-ci requires `.sha256` LF; ours
  is a superset).
- Merge action for WS-P: `scripts/build-deb.sh` has overlapping edits in the
  control/`Depends` block. Keep the sensor-lane conditional `Depends` plus the
  exact `sed -i` line; if the packaging-ci file is taken verbatim, the package
  will declare all four deps even when no collector is bundled (CI artifacts are
  unaffected because that job always builds helpers, but no-collector local
  builds become less accurate). The control template and MSI sidecar edits are
  compatible and should merge as-is.
- Documentation follow-up for WS-P: `docs/PACKAGING.md` and
  `packaging/PACKAGING_CI_5.0.md` are WS-P docs and were not changed from this
  branch. They should document `-EtwSource`, the `EBPF_COLLECTOR`/`EBPF_OBJ`
  overrides (conditional `Depends` with vs. without a bundled collector) and the
  helper artifact names above; the CI description that `Depends` is always the
  four-package set is true for packaged CI artifacts with helpers.

#### Pass / fail / skip summary and open gates

- **PASS:** flow inode/truncation/oversized-line tests; spool batch, replay,
  rotation old/new fail-closed tests; outbox batch spill/replay/at-least-once
  tests; signed repoint rotation and rollback test; targeted + race + vet +
  Linux cross-build/vet; packaging helper pytest (21); eBPF static contract;
  ws `s`/`g`/`r`; helper stub checks.
- **FAIL:** `ws_check.sh d` only for the pre-existing untracked excluded
  `docs/AEGIS_5.0_ACTION_PLAN.md` link (not introduced here; file not staged).
- **SKIP (environmental gates open, unchanged):** live eBPF attach/drop counters
  (WSL D-state PIDs 5160/5433/5500 + mounted `tracefs`; not touched), live
  auditd (WSL2 non-initial PID namespace EPERM), Windows MSI install/upgrade/
  rollback/uninstall (no VM; host `AegisAgent` not touched), Fleet E2E (no own
  isolated stack), real `dpkg-deb`/WiX package builds (stub only; WSL package
  lifecycle from §12.7 remains the prior evidence), and the 25/50 telemetry
  contract tests (pending C5, Brain/WS-A and Ember/WS-U confirmation; proposal
  only in §12.5).
- **Residual sensor limits:** `RotateKey` is wired to signed repoint only (not
  to manual credential file edits or a full re-enrollment); spool rewrite uses
  temp-file + fsync + rename without an fsync of the parent directory; the flow
  skipped-line count is logged at debug, not exported as a counter; outbox stays
  at-least-once with possible duplicates after a failed prefix rewrite, and
  overflow spill still blocks on the spool fsync.

### 12.11 Resolver-log reconciliation, sensor reliability tests and flow limits — 2026-12-26

Branch `feat/sensors`, on top of `cca49df`; `internal/flow/**` was not modified.
Commits: `8f0746c` (agent resolver-log polling with push source active),
`1cfb821` (outbox spill failure counted once + at-least-once/spill tests),
`3110041` (spool limit/error-path tests), `dcf699f` (sensor enrollment,
heartbeat/fallback/failure tests), `ccb80d9` (flow-capture alignment).

#### Resolver-log reconciliation (Network report item)

- `Agent.runFlowLoop` called `pollFlowsOnce` only when `!pushStarted`, and the
  Linux `pollFlowsOnce` was the only caller of `pollResolverLog`: with
  conntrack or AF_PACKET active, `/var/log/dnsmasq.log` was never read. Fixed
  with cross-platform `Agent.pollFlows(now, pushStarted)` (`flow_resolver.go`):
  the proc poll still runs only without a push source, and `pollResolverLog`
  now runs on every 5 s poll tick. Linux keeps `/var/log/dnsmasq.log` as the
  default path; Windows/other define an empty path and keep resolver polling a
  no-op. `37b33e8` inode-bound rotation, 64 KiB oversized-line skip, truncation
  reset and partial-line handling remain in `internal/flow`.
- `docs/benchmarks/5.0/flow-capture.md` now separates the R0 target from what
  the `feat/sensors` producer actually does: Linux ctnetlink/AF_PACKET/proc
  limits (IPv4 only, AF_PACKET `lo` only with no BPF filter, no runtime source
  failover, router profile = caps only), Windows `GetExtendedTcpTable` IPv4
  TCP only with ETW enrichment by destination (ETW is not a `NETWORK_FLOW`
  producer), other-OS empty source, resolver log (dnsmasq only, client-IP
  FIFO with global 4 096 cap, no 50/s gate or answer-IP check), table caps,
  timeouts, periodic updates, sampler, channel/outbox delivery, heartbeat
  counter subset (no Prometheus `aegis_flow_*`/`aegis_capture_*` series), and
  capture actual caps/watermark/upload/limits versus the R0 design. It also
  records that the Network branch's newer producer hardening and live flow
  tests are not merged here.

#### Sensor reliability verification added

| Area | New/relevant tests | Positive / negative evidence |
|---|---|---|
| Resolver polling wiring | `TestPollResolverLogAdoptsQueriesAcrossRotationAndOversizedLine`, `TestPollResolverLogMissingFileIsNoop` (`internal/agent`) | With `pushStarted=true` the resolver query is adopted and attached to a closed flow; an oversized (>64 KiB) line is skipped and logged at debug while the next line is parsed; no replay of an already-consumed query; a replaced inode larger than the old offset resets and parses the new query; missing file is a silent no-op. Existing `internal/flow` `TestTailResolverLog*` still cover inode rotation, truncation and partial-line waits. |
| Enrollment | `TestEnsureIdentitySensorEnrollmentFailureLeavesNoIdentity`, `TestEnsureIdentitySensorRejectsChangedServerPin` | 403 enrollment returns an error, makes one request, writes no token file and sets no client credentials; a stored server pin that no longer matches the configured server makes **zero** enrollment calls and leaves the stored identity unchanged. |
| Heartbeat/capabilities/fallback | `TestSensorHeartbeatWithoutSummaryReportsFallbackAndHidesSecret`, `TestHandleEBPFFailureWithoutAuditdLeavesAuditdFalse`, `TestStreamEBPFCollectorCleanExitEmitsThenDeclaresFallback` | Sensor host without bootstrap summary sends `sensor.mode=fallback` and `capabilities.sensor_mode=fallback`, `telemetry=true`, with no device secret in the body; 503 heartbeat returns an error containing `heartbeat`. eBPF failure with `AuditdEnabled=false` sets fallback, `ebpf=false`, keeps `auditd=false`, increments `sensor_start_failures`, sets `last_error`, and does not start the auditd tailer. Fake collector (`clean-exit`) emits one valid `PROCESS_CREATED` event, then exit-without-error triggers fallback, `ebpf=false`, `auditd=false`, failure count 1 and `last_error` containing `collector terminato senza errore`. |
| Drop/error counters | `TestSensorStateExposesDroppedEventsAndFlowFailures`, existing `TestSensorReportBudgetSamplingDropAndLogs`, `TestSensorHeartbeatPayloadCarriesCounters` | A 64-byte spool under a transient sender failure yields `outbox_dropped=3`, `outbox_failed=3` (was double-counted before `1cfb821`), and channel-full flow drops appear as `flow_dropped`; existing tests cover budget drops and heartbeat counter carriage. |
| Outbox/spool error paths | `TestReplayPrefixRemovalFailureDuplicatesOnNextPass`, `TestSpillPartialFullCountsSpooledAndDropped`, `TestSpoolDisabledMissingAndEmptyBatch`, `TestSpoolRotateKeyMissingAndEmptyUpdatesKeyOnly`, `TestSpoolRotateKeyCapacityFailureFailsClosed`, `TestSpoolReplaceOverCapPreservesExisting` | Prefix-removal failure after delivery leaves records queued and the next pass resends the same `event_id` (documented at-least-once duplicate window); partial-full spill counts `Spooled=1`, `Dropped=1`, `Failed=1` and keeps newest buffer payloads. Spool empty path returns `ErrDisabled`; default cap applies for 0; empty batch is a no-op without creating a file; all-over-cap batch returns `0, ErrFull` without creating a file; `RotateKey` on missing/empty files updates only the key and new records need it; capacity failure preserves file, temp-file cleanup and old key; over-cap `Replace` preserves existing spool and leaves no temp file. |

#### Checks executed on 2026-12-26

| Check | Result |
|---|---|
| `go test ./internal/agent ./internal/flow ./internal/guard/spool ./internal/guard/outbox ./internal/kernel ./internal/telemetry ./internal/event ./internal/networkscan ./internal/guard/etw ./internal/guard/fim ./internal/guard/monitor ./internal/guard/yara ./internal/guard/budget ./internal/guard/platform -count=1 -timeout 240s` | PASS (exit 0; all 14 packages `ok`). |
| `go test -race ./internal/agent ./internal/flow ./internal/guard/spool ./internal/guard/outbox ./internal/kernel -count=1 -timeout 300s` | PASS (exit 0). |
| `go vet ./...`; `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...`; `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/agent ./internal/flow ./internal/guard/spool ./internal/guard/outbox ./internal/kernel` | PASS (exit 0 each; includes Linux `flow_linux.go`/agent wiring and Windows host build). |
| `python aegis-ebpf/check-contract.py` | PASS: `RESULT: ALL PASS`. |
| `bash scripts/ws_check.sh s g r` | PASS: 5 ok, 0 failed, 0 skipped. |
| `bash scripts/ws_check.sh d` | FAIL (exit 1) only on pre-existing untracked excluded `docs/AEGIS_5.0_ACTION_PLAN.md:3` linking missing `KRAKEN_5.0_ACTION_PLAN.md`; no broken link from this change set. |
| `python -m pytest scripts/tests/test_agent_packaging_helpers.py scripts/tests/test_server_packaging.py -q` | PASS: 21 passed. |
| `git diff --check` | PASS: exit 0 (only Git LF/CRLF notices on Windows). |

#### Pass / fail / blocked / not started and handoff

- **PASS:** resolver-log wiring with push active + rotation/oversized/missing
  tests; enrollment positive/negative; heartbeat fallback/capabilities/secret
  absence; eBPF clean-exit and auditd-disabled fallback; drop/error counters;
  outbox at-least-once duplicate window and spill accounting; spool missing,
  disabled, capacity, rotate and replace paths; targeted tests, race, host vet,
  Linux cross-build/vet, contract check, ws `s`/`g`/`r`, packaging pytest,
  `git diff --check`.
- **FAIL:** `ws_check.sh d` only for the pre-existing untracked excluded
  `docs/AEGIS_5.0_ACTION_PLAN.md` link (not staged, not modified here).
- **BLOCKED / NOT STARTED (not claimed as live):** live eBPF attach and drop
  counters (WSL D-state PIDs 5160/5433/5500 + `tracefs`), live auditd (PID
  namespace EPERM), live Linux router/OpenWrt flow capture, live Windows
  MSI/ETW or ETW flow production, flow loadtest/soak/CPU/RSS and spool MB/s,
  live Linux capture/tap + Brain capture-storage/expiry E2E, Fleet E2E on an
  isolated stack (none owned by this lane), real package builds, and the 25/50
  telemetry contract tests (proposal PENDING C5, Brain/WS-A, Ember/WS-U).
- **Last event / ingest lag / stale UI:** the sensor heartbeat exposes flow and
  outbox counters but no `last_event` timestamp or ingest-lag field; stale and
  `last_seen` presentation is Brain/WS-A and Fleet UI/WS-U ownership. It was
  not implemented or verified in this lane; handoff to those lanes rather than
  claiming evidence here.
- **Handoff to Network (WS-R):** `37b33e8` resolver rotation is present and now
  polled while push sources are active; `flow-capture.md` is aligned to this
  branch's producer. The Network branch's newer flow hardening (close-time
  timestamps, ambiguous-DNS drop, 50 qnames/s gate, IPv6/proc6 coverage,
  all-interface BPF packet source, owner resolution, live flow tests) remains
  unmerged and must be reconciled in the Network/WS-R lane.
- **Residual sensor limits:** resolver path is fixed to `/var/log/dnsmasq.log`;
  DNS orphan/sampled and skipped-line counters are not exported to heartbeat or
  Prometheus; flow source selection has no runtime failover; no Prometheus
  `aegis_flow_*`/`aegis_capture_*` series; capture role check/Brain audit rows
  and Brain-side expiry are not in this branch; spool rewrite still lacks parent
  directory fsync; outbox remains at-least-once with duplicates possible after
  failed prefix removal and overflow spill still holds the spill lock during
  fsync.
- **Cleanup:** no live stack (`127.0.0.1:13000`) or containers were touched;
  new tests use `t.TempDir()` and `httptest` servers closed in the test; the
  `/proc` and kernel live gates were not invoked. Temporary test files/dirs are
  removed by the Go test framework; no project files outside the commits were
  changed or staged.

## 12.12 Agent flow E2E on disposable stack — 2026-12-29

Branch `5.0/par-agents-network`, base
`7383012b03d2890a0c34bf481402e1e21ed5d8aa`. This supersedes the stale S1
baseline as current evidence; sections above that cite `67e77e3` are
historical and are not re-labelled as current. Raw evidence:
`docs/benchmarks/5.0/raw/flow-e2e-2026-12-29/` (summary + API/DB/UI/log files),
repeater `scripts/flow_e2e.py` (`--output <dir>`), probe
`scripts/flow_e2e_probe.py`, UI check `scripts/flow_e2e_ui.cjs`.

- **Setup:** own disposable project `aegis-par-agents-network` on Compose
  private network, own ports; images reused locally
  (`fga2-aegis-brain:latest` `sha256:0cc81bdc...`, `fga2-aegis-frontend:latest`
  `sha256:69320f72...`), Postgres 16, Redis; agent built from this tree for
  `linux/amd64` with `-profile sensor`, build version `5.0.0-flow-e2e`
  (sha256 `6f81644e...`). No host/WSL/VM changes; no live `aegis-w3` or
  `aegis-gate` touched.
- **Enrollment / heartbeat / Fleet states:** real agent enrollment against
  Brain (no mock), record in Brain DB and `/api/v1/agents`:
  `agent_version=5.0.0-flow-e2e`, `os_type=Linux`,
  `capabilities.sensor_mode=fallback` (no eBPF/auditd in container),
  `capabilities.mode=sensor`, `capabilities.profile=sensor`; initial
  `last_event_type=METRICS_REPORT` (healthy host with zero flows); after the
  real flow `last_event_type=NETWORK_FLOW`; status transitions observed:
  `online` → `stale` (heartbeat paused) → `offline` (heartbeat resumed/expired)
  → `online` (restored).
- **Real flow:** `nf_conntrack_acct=1` and raw iptables CT rule inside the
  disposable agent container; client/server loopback TCP
  `127.0.0.1:57476 → 127.0.0.1:36805`; persisted `flow_records.id=1`,
  `flow_id=eed032100ff7f70e`, `src_port=57476`, `dst_port=36805`, `tcp`,
  `closed`, `flow_bytes=426`, `flow_packets=7`, `flow_sensor=conntrack`,
  `direction=unknown` (loopback), `owner_process=null`, `dns_qname=null`,
  `flow_truncated=false`. DB columns are metadata-only; `/api/v1/flows`
  returns the same row (`count:1`). Log scan: no secret values, no flow
  payload markers; raw logs redacted.
- **UI without mock:** real frontend nginx + Playwright Chromium on the
  Compose network; login and Firewall page, zero `page.route`; flow row
  visible with `sensor: conntrack`, loopback badge, `tcp · closed`,
  `426 B / 7 pkts`, unknown process; 0 page errors, 0 console errors;
  screenshot `ui-flows.png`; note `records shown (limit 100)`.
- **Contract limit:** `/api/v1/flows` response keys are only `count` and
  `flows` (no `total`, `offset`, `next`); UI loads `limit: 100` and filters
  locally. Declared as handoff to 05/06; `frontend/**` was not modified.
- **Checks / cleanup:** 32/32 harness checks true, `cleanup_ok=true`;
  containers, networks, volumes and images created by the project removed;
  ports released; no residual load/UI containers.
- **Limits (not claimed as measured here):** Linux AF_PACKET and `/proc`
  fallbacks are unit-tested only in this session; Windows ETW / TCP poll and
  real Windows host not executed (helper needs elevation; non-elevated token
  exits 2); resolver-log DNS qname not live in the container; Brain does not
  persist the nested heartbeat `sensor` object (flow source health/reason/
  fallback/counters remain unverified on the Fleets API — handoff 05); R6
  2 000 flows/s/10 000 flows/soak not measured; OpenWrt, K8s/HA, production
  outside scope. See `consumption.md` for the 500-flow 60 s benchmark and
  `flow-capture.md` for current source limits.


## 12.13 Flow owner, DNS, latency, near-real-time and continuous ring E2E — 2026-12-29

Follow-up on `5.0/par-agents-network` after `2d39ea3`. This extends §12.12 with
separate real runs on the same disposable stack; every listed raw directory has
`cleanup_ok=true` and all checks true.

- **Linux owner resolution:** `internal/flow/owner_scan.go` scans
  `/proc/net/{tcp,tcp6,udp,udp6}` inodes and `/proc/<pid>/fd` links every 2 s,
  matching direct then reverse tuple and never replacing a conflicting owner.
  `raw/flow-e2e-owner-2026-12-29/`: 33/33 checks, `owner_process="python"` on a
  real loopback flow.
- **Configurable resolver log / DNS:** `resolver_log` /
  `AEGIS_RESOLVER_LOG` (default `/var/log/dnsmasq.log` on Linux, empty
  elsewhere; `off|none|disabled` disables). `raw/flow-e2e-dns-2026-12-29/`:
  43/43 checks, outbound flow correlates `dns_qname=flow-e2e-dns.example`,
  owner `python`, DB/API/UI consistent.
- **Close-to-API latency:** `raw/flow-e2e-latency-2026-12-29/`: 45/45 checks,
  5 samples with 100 ms polling, min 19.634 ms, p50 86.54 ms, p95/max 126.065 ms.
- **Near-real-time snapshots:** `flow_open_emit_seconds` default 5 s,
  `flow_update_seconds` default 30 s (`-1`/`0` env disables; zero flow options
  keep the legacy 300 s / +1 MiB / +100k rule).
  `raw/flow-e2e-realtime-2026-12-29/`: 49/49 checks with 2 s/2 s, open
  `established` visible in 2 156.639 ms, update before close, same `flow_id`.
- **Continuous pcap ring:** opt-in `capture_continuous` (default off), local
  `<agent home>/capture/continuous/ring-*.pcap`, bounded by segment count and
  bytes, Linux AF_PACKET tap, no automatic upload.
  `raw/flow-e2e-continuous-2026-12-29/`: 55/55 checks combined, 3 files /
  4 614 bytes / magic `d4c3b2a1`, heartbeat `capture_continuous_state=running`
  with 44 packets and 0 dropped. Brain/UI retrieval is handoff 06.
- **Limits unchanged:** Windows ETW live/UAC, Windows resolver, R6
  2 000 flows/s, 10 000 concurrent, soak 7 g, OpenWrt/K8s/HA and continuous
  ring consumption are not measured; no native client sound available.

## 12.14 Live capture, ring upload on-demand, fallback/ETW and benchmarks — 2026-12-30

Branch `5.0/par-agents-network`, commits `ee921fb`, `fd0a293`, `b8066f5`,
`2c4b78d`, `e576914`, `eddfdda`, `76137cf` (no push/merge/tag). Raw evidence
directories are under `docs/benchmarks/5.0/raw/`. This section supersedes the
"unit-only" and "handoff 05/06" statements in §12.12/§12.13.

- **Hybrid capture model:** flow metadata stays the continuous producer; pcap
  remains on-demand plus the opt-in local bounded ring. A ring session request
  (`source=ring`, `iface=ring`, `duration_s=0`, `max_packets=0`) makes the agent
  upload the newest local segment (`CAPTURE_RING_UPLOAD`; finished segment
  preferred, active fallback) through the existing upload endpoint; the local
  ring file is not deleted and nothing is uploaded automatically. Brain derives
  `source` from `iface == "ring"`, returns additive `source`, writes
  `capture.request`/`capture.upload`/`capture.download` audit rows with
  `source`, refuses ring stop with 409, and maps failed `CAPTURE_*` ACKs to
  `failed` via `session=<id>`; no DB migration.
- **Live E2E capture + ring upload** (`raw/flow-e2e-capture-2026-12-30/`, 74/74
  checks, `cleanup_ok=true`, no-mock UI, images rebuilt from this tree:
  `apn-aegis-brain:latest` `sha256:bde5df0f...`, `apn-aegis-frontend:latest`
  `sha256:4ce34746...`): live `lo` capture 52 300 B `source=live`; ring upload
  34 584 B from `ring-20261230T104050.169741034Z-000010.pcap` `source=ring`;
  both downloaded with matching bytes/sha256 and audit rows; local ring files
  kept (3 files, 105 912 B); ring stop 409; UI Capture page renders live and
  ring rows, RING badge, 33.8 KB, Download, no Stop; capabilities persisted in
  Brain: `flow_sensor=conntrack`, `flow_source_health=ok`,
  `flow_counters=conntrack_dump_refresh`. `flow-e2e-capture-2026-12-30` latency
  5 samples min 57.98 / p50 96.216 / p95/max 128.565 ms.
- **Fallback / conntrack live component tests**
  (`raw/apn-flow-fallback-live-20261230/`): AF_PACKET all-interface UDP (loopback
  + external) and live DNS correlation; conntrack liveness fallback to `/proc`
  in clean netns; startup proc fallback as non-root (`uid 65534`); conntrack
  live acct-on and acct-off (`unavailable_acct_off`); worker stop release; all
  tests PASS in disposable containers.
- **Windows ETW elevated** (`raw/etw-live-20261230/`): helper
  (`aegis-etw.exe`, 77 306 B, sha256 `17b2bdee...`) ran elevated, captured
  1 937 JSONL lines / 1 905 `NETWORK_DATA` across IDs 10/11/26/27/42/43/58/59
  with loopback IPv4/IPv6, traffic 120/120 TCP4/TCP6 + 160/160 UDP4/UDP6
  events; `TestETWLiveHelperFileMapping` exit 0 (1 905 mapped, 33 active
  entries expired, 0 wrong direction, no invented counters); full Windows agent
  host E2E/TCP owner poll live not executed.
- **Ring consumption** (`raw/apn-ring-consumption-2026-12-30/`): see
  `consumption.md`; agent PID 1 0.45% idle → 5.01% one-core load, RSS stable
  (19.52 → 19.18 MiB peak sampled, growth -0.34 MiB), ring 3 files /
  1 357 812 B / 23 084 packets / 0 dropped, magic `d4c3b2a1`.
- **R6 load probe** (`raw/apn-load-probe-20261230/`): 2-vCPU container,
  `GOMAXPROCS=2`, 1x 2 000 flows/s listener CPU **7.65%** (p99 0.727 ms,
  0 errors/drops), 2x 4 000 flows/s **10.65%** (p99 0.929 ms), unthrottled
  3 355 events/s with 35 source drops / 5 040 missing; ≤5% gate **NOT met**;
  10 000 concurrent and 7-day soak unmeasured.
- **Pagination:** current branch keeps `/api/v1/flows` `{count, flows}` and UI
  limit 100; implementation/docs exist on branch `5.0/par-brain-api`
  (`e253ab0`, `5c4cd20`), not duplicated here; reconcile at integration.
- **Unchanged limits:** OpenWrt hardware, K8s/HA, multi-host, 7-day soak,
  production/quiet host, native client sound not available; do not claim GA
  scale sign-off.

## 12.15 Sensor reliability, optimized flow E2E and R6 rerun — 2026-12-30

Branch `5.0/par-agents-network`, base `7383012`, HEAD before this session
`50c8c24`; code commits `436cdc6` (agent reliability), `2b23218` (flow
hot-path), `30182c5` (R6 harness), `ddfd86b` (E2E probe token reuse). Raw
evidence is under `docs/benchmarks/5.0/raw/`. This section supersedes the
"not measured / unit-only" statements in §12.14 for the items below; open
gates remain open.

### Sensor reliability and cycle (Phase GA 2)

- `internal/agent/agent.go`: heartbeat, telemetry and command loops now run
  as three independent `runLoop` goroutines with cancellable context and
  `WaitGroup`; `commandPollInterval` is a variable for tests. A failure in one
  loop no longer stops the other loops; restart requests are serialized by
  `restartMu` (`update_apply.go`).
- Health is exposed without secrets or payload: `heartbeat_failures`,
  `last_heartbeat_error`, `last_heartbeat_ok_unix`, `telemetry_failures`,
  `last_telemetry_error`, `last_telemetry_ok_unix`, `sensor_start_failures`
  and `last_error` are sanitized/redacted and bounded to 240 runes; flow
  capabilities add `flow_active`, `flow_emitted`, `flow_admitted`,
  `flow_dropped`, `flow_evicted`, `flow_sampled`, and `sensorState` adds
  `flow_admitted`. A failed collector is not reported as a healthy host with
  zero events: `sensor_mode=fallback`, source health/reason and last error
  stay visible.
- Regression tests in `internal/agent/sensor_reliability_test.go`:
  `TestRunLoopsStayIndependentAndRecoverHeartbeat`,
  `TestCapabilitiesExposeSanitizedSensorHealth`,
  `TestSanitizeAgentTextBoundsAndRedacts` — PASS; `go test ./internal/agent
  -count=1` PASS. Full Windows suite, vet and 8 cross-builds PASS (see
  `STATUS.md`). No live Windows full-agent E2E or TCP owner poll was run;
  elevated ETW helper evidence remains `raw/etw-live-20261230/`.

### Flow hot-path, R6 and live checks

- Optimized flow code (`436cdc6`/`2b23218`): iterative conntrack attribute
  parser and direct-mapped IP cache, canonical pair-key table with entry pool
  and cached validation, fast IPv4/local-IP helpers, `SO_RCVBUFFORCE` 8 MB
  with `SO_RCVBUF` fallback, and `flow_admitted` accounting; regression tests
  added in `flow_quality_test.go` and `flow_limits_test.go`.
- R6 (`raw/apn-r6-2026-12-30/`, 2-vCPU/1 GiB privileged container,
  `GOMAXPROCS=2`, shared WSL2 host; one-core CPU = listener CPU / wall time):
  optimized 1x 2 000 flows/s **6.03%** mean (baseline 7.07%; repeats
  6.00/6.00/6.10) and 2x 4 000 flows/s **7.93%** (baseline 9.57%), with 0
  source drops and 0 table-unaccounted events (baseline had 3 source drops
  and 69/80/140 missing in repeats). 10 000 concurrent: 10 000 held, 40 000
  new flows, 0 missing, 0 table-unaccounted, 0 source drops, CPU 6.56%, RSS
  20.4 MB. Unthrottled 10 s: 39 624 generated flows/s, 3 536 events/s,
  0 source drops, 0 table-unaccounted, 1:32 sampling. **R6 ≤5% CPU gate: FAIL**
  (threshold, workload and normalisation unchanged).
- Live Linux flow tests on the optimized test binary in a disposable netns
  container (`raw/apn-r6-2026-12-30/linux-flow-live-opt.txt`): conntrack live
  loopback, short flow before refresh, stop releases workers, AF_PACKET filter
  attach PASS; expected skips for tests needing separate netns/acct=0/
  non-loopback interface.
- Optimized E2E (`raw/apn-flow-e2e-opt-20261230/`, 74/74 checks,
  `cleanup_ok=true`): live capture 52 660 B, ring upload 35 304 B, downloads
  byte/hash equal, audit rows, local ring kept and stop 409, metadata-only
  DB/API flow, owner process, DNS, online/stale/offline, continuous ring and
  no-mock UI; screenshots visually inspected (Capture both COMPLETED rows with
  Download; Flows table real conntrack loopback rows). Probe token caching
  (`ddfd86b`) reduced logins to 2 and `429` responses to 0.
- R7 nftables live rerun (`raw/apn-r7-nftables-20261230/`, disposable
  privileged container, no host firewall change): exit 0, `PASS`, ruleset hash
  `f0b1ae3536736b337e3dfdce1e9e8503`. R8 live Windows firewall apply remains
  **BLOCKED** (requires disposable elevated Windows VM; host mutation is
  forbidden).
- 7-day soak: protocol/metrics/manifest prepared in `soak-7d.md`; status
  **BLOCKED / NOT STARTED**; no short-run substitution. Pagination of
  `/api/v1/flows` remains on `5.0/par-brain-api` (`e253ab0`, `5c4cd20`); UI
  limit 100 is still a known limit.
- Verification matrix: `gofmt -l .` empty; Windows/Linux `go vet ./...` exit
  0; Windows `go test ./... -count=1 -timeout=180s` all packages ok; 8
  cross-builds (linux amd64/arm64/armv7/mipsle, windows amd64/arm64, darwin
  amd64/arm64) exit 0; eBPF contract `RESULT: ALL PASS`;
  `scripts/ws_check.sh r` and `d` PASS; `git diff --check` clean; eBPF flake
  `TestStreamEBPFStopsCollectorWhenScannerFails` 20/20 isolated and 20/20
  under 4 parallel `go build -a` (all builds exit 0) — raw
  `raw/apn-ebpf-flake-20261230.txt` (sha256 `a26e60db…`).
- Cleanup: E2E stack removed by harness (`cleanup_ok=true`); throwaway images
  `apn-aegis-brain:latest`, `apn-aegis-frontend:latest`, `apn-r6-probe:local`
  removed; no `apn-*` container/network/volume/image remains.
- Still outside scope / inputs missing: full Windows agent E2E and TCP owner
  poll live, OpenWrt hardware, K8s/HA, multi-host, dedicated production-like
  host, frozen RC and seven-day host for soak, R6 CPU mitigation, pagination
  integration; native client sound is not available (no workaround).
