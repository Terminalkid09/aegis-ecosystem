# Sensor inventory — 5.0 (WS-S S1)

Measured on 2026-12-12 from branch `5.0/ws-s-schema` at `67e77e3`, before any
WS-S code change. Every number below comes from a run on the two hosts in
§1.2, not from a previous document. Where a collector could not be exercised,
the row says **not measured** and names the reason.

Scope: the eight packages owned by WS-S — `internal/telemetry`, `internal/kernel`,
`internal/networkscan`, `internal/event`, `internal/guard/{etw,fim,monitor,yara}`.
The table covers every non-test `.go` file in those packages (22 files).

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
| `gopsutil.go` | Active enrichment: process metadata cache, connections, users, anomalies | process list sorted by CPU (cap 25), flows (cap 50), user list | included in snapshot | included above | 6/min | Metadata cache TTL 30 s; process sampling rotates in 3 groups. On Linux `parentPIDs()` is nil, so `parent_pid` is absent (0/25 measured) — see §5.4. |
| `collector_windows.go` | Windows `NewCollector` | CPU, RAM, disk, network counters, then `enrichSnapshot` | 10 s | **9,896 B** | 6/min | 25 processes, 50 flows, 0 users on this host. |
| `collector_linux.go` | Linux `NewCollector` | `/proc` CPU/RAM/disk/network, then `enrichSnapshot` | 10 s | **3,598 B** | 6/min | 25 processes, 0 flows (no ESTABLISHED TCP at measurement time), 1 user. |
| `collector_other.go` | Unsupported-OS collector | No snapshot fields | — | — | — | **Not measured, reason:** not built for Windows/Linux; no event kind. |
| `ppid_windows.go` | Toolhelp snapshot → `parent_pid` map | PID→PPID map | per snapshot | included in payload | 6/min | One snapshot for all PIDs (~1 ms), avoids per-process `Ppid()`. |
| `ppid_other.go` | Non-Windows stub | returns nil | per snapshot | — | — | **Defect, see §5.4:** the comment says `/proc/<pid>/stat` is read per process, but no code does it, so Linux `parent_pid` is always 0. |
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
| `scan.go` | Ping + TCP connect scan of a CIDR | `cidr`, `scan_hosts[]` with `ip_address`, `hostname`, `open_ports`, `os_guess` | on demand (command) | **155 B** Windows, **138 B** Linux for 1 host / 2 ports | one per scan | Bounds: /24 minimum prefix, 20 ports, 50 ms–1 s timeout. **No `event_type`**, only open ports (no state), no size cap. 648 ms Windows vs 24 ms Linux (DNS + ICMP differences). |

### 2.4 `internal/event` — envelope

| File | Event / role | Fields | Cadence | Bytes/event (measured) | Events/host/min | Notes |
|---|---|---|---|---|---:|---|
| `event.go` | Canonical schema-v2 envelope and `Validate` | all optional v2 fields (`boot_id`, `session_id`, `signature`, `provenance`, `quality`, `sampling`, `drop_reason`, …) | per event | **165 B** minimal event; **435.5 B** mean / **807 B** max in the monitor run; **592.5 B** mean Linux monitor | — | Maximum observed is below the Brain `command_line` cap (4,096), but the agent itself does not cap the command line (§5.6). |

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
| `monitor.go` | 1 s process poll; dedupe by PID+start time; heuristics | `pid`, `parent_pid`, `parent_process_name`, `process_name`, `process_path`, `user`, `file_hash`, `thread_count`, `command_line`, `proc_start_ns`, `signature` (Windows), `provenance=toolhelp`, `quality` | 1 s | **435.5 B** mean / **788 B** max Windows idle; **592.5 B** mean / **595 B** max Linux idle | **114/min** Windows idle; **8/min** Linux idle | Path/command line/user are filled only for newly seen processes (`fillDetails`); exits reuse cached identity. Metadata TTL 30 s, cache max 4,096. Short-lived recovery: **5/50** Windows, **0/50** Linux (§6). |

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
| Parent chain | `parent_pid` + `parent_process_name` (25/25 telemetry, 114/114 monitor) | Monitor 55/55; **telemetry 0/25** | Linux telemetry PPID defect (§5.4); eBPF exit has `ppid=0`. |
| Command line | Monitor on first sight; ETW carries `cmdline` | Monitor first sight; eBPF has no command line | eBPF cannot answer "what arguments"; auditd can, if installed. |
| User / session | `user` from token; no session id | `user` from `/proc`; no session id | `session_id` is never populated by either collector. |
| Binary signature | `signature` (Authenticode; this host reports `unsigned:Unknown`) | not available | Expected OS gap; `unknown` and `unsigned` are conflated today (§5.6). |
| File events | fsnotify (ReadDirectoryChangesW) | fsnotify (inotify) | Same schema and hash; path syntax differs. |
| Network flows | gopsutil, 50 flows observed | gopsutil, 0 flows observed (no ESTABLISHED TCP) | Same code path; Linux flow attribution still unproven on a busy host. |
| Network scan | ICMP + TCP, 648 ms for 1 host | ICMP + TCP, 24 ms for 1 host | Same result shape; Windows latency dominated by DNS/ICMP. |
| Kernel source | ETW Kernel-Process/Kernel-Network (needs elevation) | eBPF tracepoint/kprobe (needs CAP_BPF/root) or auditd | No common kernel source; parity is at the event shape, not the mechanism. |
| Short-lived processes | ETW can see them; polling 5/50 | eBPF 50/50; polling 0/50 | Windows proof blocked by elevation; Linux proof measured. |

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
   exited. S2.
4. **Linux telemetry loses the parent.** `ppid_other.go` returns nil and
   `enrichProcesses` replaces the `/proc` list, so `parent_pid` was **0/25**
   on Linux while Windows was 25/25. The monitor path is not affected
   (55/55). S2.
5. **The exit stream is noisy and parentless.** `do_exit` fires per thread;
   idle 10 s produced 4 created vs 63 exited, all with `ppid=0`, and
   `EventToReport` drops `exit_code`. The consumer cannot correlate an exit
   with its create or its parent. S2/S3.
6. **Command line and signature lose information.** Monitor stores the raw
   command line with no declared cap (Brain caps at 4,096); path/command line
   are only present on the first event; `signature` is
   `unsigned:Unknown`, so "not signed", "signature check failed" and
   "unknown" are one value. S2.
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
| ETW helper | Windows 11 | — | **not measured** | **not measured** | `aegis-etw.exe` exits 2 with a filtered token; no live session. |
| C no-op control | Windows 11 | 11.1 s for 50 (0.74 s for one) | — | — | Confirms the ~0.2–0.7 s per-process cost is host-side, not the Go harness. |

Consequence for S2: on Linux the eBPF path already satisfies "fully recoverable";
on Windows the ETW path is the only candidate and it cannot be proven in this
non-elevated session. The inventory states the limit instead of claiming parity.

## 7. Not measured, with reason

| Item | Reason |
|---|---|
| Live ETW process/network stream | Helper requires an elevated token; this session has a filtered administrator token. |
| Live auditd stream | auditd is not installed in WSL (`systemctl` inactive, no `/var/log/audit`). |
| Live YARA scan | No `yara64.exe` / rules in the tree; `Available()` is false. |
| Bare-metal Linux eBPF | Only WSL2 6.6.87.2 was available; BTF and caps are present, but this is not a distribution kernel. |
| macOS collectors | Not implemented by design (EndpointSecurity entitlement); polling fallback only. |
| Windows kernel callbacks | Out of scope by the WS-S plan; ETW is the supported source. |
| 24 h soak / worst-case fleet volume | Not run here; S6 owns the budget and the sampling behaviour. |

## 8. What this means for the next tasks

- **S2** must add the provenance fields that are missing (session, Linux PPID,
  exit correlation), normalise and cap the command line with the original in a
  second field, make `unknown` a distinct signature value, and prove PID reuse
  with a test. The Windows burst remains blocked until ETW can run elevated;
  the document records 5/50 instead of claiming 50/50.
- **S3** must turn a failed eBPF start into one warning, one metric and an
  honest C5 value, and add the eBPF/auditd parity test. Module diffing needs a
  schema/consumer decision before it can be an event (no `MODULE_*` kind exists
  today).
- **S4** can normalise the scan result, add port state and the size cap with a
  test; the `NETWORK_FLOW` seam stays blocked until WS-R R1 creates
  `internal/flow/`. No second producer will be added.
- **S5/S6** need approval; S5 is the only place where the schema is promoted
  and frozen, and S6 owns the budget number derived from §3.
