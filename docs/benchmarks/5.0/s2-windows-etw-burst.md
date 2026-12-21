# S2 — Windows ETW burst: 50 short-lived processes, measured

**Task:** WS-S S2 acceptance row — "a scripted burst of 50 short-lived processes is
fully recoverable from the emitted events, on both OSes, with the count measured."

**Date:** 2026-12-12
**Host:** Windows 11 Home 10.0.26300, elevated session (UAC accepted by the operator)
**Commit:** `ed84414` on `5.0/ws-s-schema`
**Linux side:** already recorded in `STATUS.md` (S1 §6: eBPF recovered 50/50 created
and 50/50 exited in 11 ms). This file covers the Windows row that was open.

## What was run

The helper is the C source in `aegis-ebpf/aegis_etw.c`, built with the command the
project's own README documents:

```bash
gcc -O2 -Wall aegis_etw.c -o aegis-etw.exe -ladvapi32 -ltdh -lws2_32
```

Built binary SHA-256: `981797a75c7f0610ad7a4a309bc36fb457ccd12b0af8414e98943a949a694ca4`

Then, in one elevated PowerShell session:

1. `logman stop AegisKernelProcess -ets` — clear any stale session first.
2. Start `aegis-etw.exe`, stdout redirected to `logs/s2-etw3.jsonl`.
3. Wait 3 s for the session to attach (`aegis-etw: listening (session=AegisKernelProcess)`).
4. Launch 50 `cmd.exe /c exit` processes, each awaited individually.
5. Wait 5 s, stop the helper, stop the session.

Burst wall time: **41,599 ms** (50 processes, ~832 ms each — process creation on this
host is slow under an antivirus filter, which is itself why the burst is a fair test).

## Result

| Measure | Value |
|---|---|
| Events captured | **595** |
| `PROCESS_CREATED` | 285 |
| `PROCESS_EXITED` | 284 |
| `CONNECTION_ESTABLISHED` | 26 |
| `cmd.exe` created | **50** |
| `cmd.exe` exited | **50** |
| Distinct PIDs created | **50** |
| Distinct PIDs exited | **50** |
| PIDs with both created and exited | **50** |

**Recovery: 50/50 created, 50/50 exited.** Every process in the burst is present in
the stream with both its start and its end, and every PID is distinct — no PID reuse
collapse, no duplicate identity for one process.

Sample created event:

```json
{"ts_ns":588607057748500,"ts_wall_ns":1797073006873799300,"pid":21204,"ppid":5636,
 "uid":0,"comm":"cmd.exe",
 "filename":"\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
 "event_type":"PROCESS_CREATED"}
```

Sample exited event for the same PID:

```json
{"ts_ns":588608049811000,"ts_wall_ns":1797073007545089000,"pid":21204,"ppid":0,
 "uid":0,"comm":"cmd.exe","filename":"cmd.exe","event_type":"PROCESS_EXITED",
 "exit_code":0}
```

The created event carries the full device path; the exited event carries the exit
code. Both carry dual timestamps (`ts_ns` monotonic, `ts_wall_ns` wall clock), which
is the v2 contract.

## Why the earlier attempt failed, and what it proves

The first two attempts captured **0 events**. The cause was not the privilege level:
it was a stale ETW session left behind by the earlier agent run.

```
StartTrace: session AegisKernelProcess already exists (another agent or a stale
session). Stop it explicitly with `logman stop AegisKernelProcess -ets` or pass --replace.
```

This is a real operational finding, not a test artefact: **a crashed or killed agent
leaves `AegisKernelProcess` running, and the next helper refuses to start.** The
helper's error message is correct and actionable, but nothing in the agent's startup
path clears the stale session. A host that has had one hard kill will silently fall
back to polling until an operator runs `logman` by hand.

Recommendation (not applied — it is a code change, and the operator asked to be
consulted before component changes): have the agent attempt `--replace` or stop the
session itself when `Available()` reports `session-exists`, and record the recovery
in the heartbeat's `sensor_mode` companion so it is visible rather than silent.

## What this does not prove

- **Polling fallback parity.** The 5/50 created and 0/50 exited figure recorded in
  `STATUS.md` for the polling path was not re-measured here; this run is ETW only.
- **Long-running hosts.** One burst on one host. Sustained load, session rotation and
  buffer pressure over hours are not covered.
- **Non-elevated operation.** Correctly refused (exit 2), which is the designed
  behaviour, but it means the Windows endpoint profile requires an elevated service
  account in production — a deployment constraint, not a test result.
- **macOS.** No hardware; unchanged from the existing declaration.

## Reproduce

```powershell
# elevated
logman stop AegisKernelProcess -ets
$p = Start-Process .\dist\aegis-etw.exe -RedirectStandardOutput .\logs\s2-etw3.jsonl `
       -RedirectStandardError .\logs\s2-etw3.err -PassThru
Start-Sleep 3
1..50 | ForEach-Object { (Start-Process cmd.exe -ArgumentList '/c','exit' -PassThru -WindowStyle Hidden).WaitForExit() }
Start-Sleep 5
Stop-Process -Id $p.Id -Force
logman stop AegisKernelProcess -ets

# count
Get-Content .\logs\s2-etw3.jsonl | ConvertFrom-Json |
  Where-Object comm -eq 'cmd.exe' | Group-Object event_type
```

## 2026-12-19 rerun — ETW burst under UAC (same helper SHA-256)

A rerun on 2026-12-19 with the helper `dist/aegis-etw.exe` (same SHA-256 `981797a75c7f0610ad7a4a309bc36fb457ccd12b0af8414e98943a949a694ca4`) under an operator-accepted UAC elevation captured a 50-process `cmd.exe /c exit` burst:

| Measure | Value |
|---|---|
| Burst wall time | 6,503 ms |
| Events total | 301 |
| `cmd.exe` created / exited | 50 / 50 |
| Distinct PIDs created / exited | 50 / 50 |
| PIDs with both created and exited | 50 |

Raw: `docs/benchmarks/5.0/raw/etw-burst-2026-12-19.txt` and `etw-burst-2026-12-19.jsonl`. This confirms the elevated ETW helper still captures a full 50/50 short-lived process burst on the current host. It does not measure active-ETW CPU overhead, sustained load, session rotation/buffer pressure over hours, polling fallback parity, or macOS; the active-ETW Windows CPU residual stays open.
