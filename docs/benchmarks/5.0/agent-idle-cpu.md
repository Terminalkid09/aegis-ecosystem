# Agent idle CPU: the periodic spike, measured and removed

date: 2026-12-06
host: Windows 11, this lab machine (~430 processes); Go 1.27.4 windows/amd64
binary: `aegis-agent.exe -profile sensor`, server unreachable
(`http://127.0.0.1:65500`) so the only work measured is the agent's own.

## What the operator saw

Near-zero CPU, then a short spike (12–20 % of one core), then back to zero:
cyclic, every telemetry tick. It was real collection work, not a background
task or network traffic.

## Root cause, after profiling

Three separate costs stacked up, and only the last one mattered:

1. **Two full collections per tick** (heartbeat + report); the heartbeat no
   longer samples.
2. **`process.Processes()`** creates an object per PID (~60 ms on 430
   processes). `process.Pids()` is one snapshot (~0.5 ms).
3. **`Process.Ppid()`** — the real spike. gopsutil on Windows takes a toolhelp
   snapshot *per call* (~8 ms), so 430 calls cost ~3.4 s of CPU. A CPU profile
   (`pprof`, 30 s) attributed 87 % of the agent's samples to `Ppid` inside
   `enrichProcesses`. One toolhelp snapshot for all parents is ~1 ms
   (`ppid_windows.go`, `golang.org/x/sys/windows`).

The 3.4 s burst arrived with the first send, which is why the graph showed a
single huge spike at ~36 s of uptime and smaller ones afterwards.

## What changed

- heartbeat no longer collects a second snapshot;
- metadata (`name`, path, user, parent) cached per PID for 5 min + jitter, so
  the per-process handle/token calls happen once per process, not per tick;
- CPU and memory per process are sampled on a 3-tick rotation (~30 s per PID,
  new PIDs immediately); the process list stays fresh without one big pass;
- parent PIDs come from a single toolhelp snapshot.

## Result

60 s steady state after a 45 s warm-up, CPU sampled every 500 ms (87 windows):

| Build | mean | max | windows > 5 % |
|---|---|---|---|
| process table every 30 s (previous commit) | 0.35 % | 15.0 % | 2 |
| + per-PID rotation | 0.21 % | 15.3 % | 2 |
| + one-snapshot parents | **0.07 %** | **3.1 %** | **0** |

The rotation alone did not help because `Ppid` dominated; the last line is the
fix. Cold start still pays one pass over the process table (exe path and token
per new PID, ~0.4 s once), which is a single visible touch at service start.

## Does not prove

- One host, ~430 processes, Windows only: a fleet with 3 000 processes scales
  the one-time pass, not the steady state.
- Detection freshness for a process that is not in the current rotation: its
  CPU/memory value can be up to ~30 s old. The 1 s endpoint monitor is the
  real-time path and is unaffected.
- The cost of Authenticode and file hashing for new processes launched by the
  endpoint monitor: still per new process, by design.
