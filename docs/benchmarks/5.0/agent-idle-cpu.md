# Agent idle CPU: periodic spikes, measured before and after

date: 2026-12-06
host: Windows 11, this lab machine; Go 1.27.4 windows/amd64
commit: current `5.0/w1-removal` working tree vs `57d02e4` (worktree at HEAD)
binary: `aegis-agent.exe -profile sensor`, same token file, server unreachable
(`http://127.0.0.1:65500`) so the only variable is the collector.

## Why the graph looked cyclic

The agent was not idle-by-design: every telemetry tick (10 s) ran **two** full
host collections (heartbeat + report), and each collection resolved `Exe()` and
`Username()` for every process. On Windows those two calls open a handle and a
process token each, so a ~300-process host paid ~600 extra syscalls per tick:
one short spike (12–20 % of one core) followed by near-zero, repeating.

## Method

Same host, same 35 s window, 69 half-second windows. CPU is
`Get-Process aafter`/`abefore` total CPU seconds sampled every 500 ms; percent is
`delta_cpu / delta_wall * 100` (one core = 100 %).

```
python scripts/... (see the command below)
git worktree add .tmp/aegis-before HEAD
go build -o /tmp/abefore.exe ./cmd/aegis-agent   # in the worktree
go build -o /tmp/aafter.exe  ./cmd/aegis-agent   # current tree
AEGIS_SERVER_URL=http://127.0.0.1:65500 ... /tmp/abefore.exe -profile sensor
powershell -File bench.ps1 -Name abefore
```

## Result

| Window | mean | p95 | max | windows > 5 % | windows > 10 % |
|---|---|---|---|---|---|
| before | 0.62 % | 0.00 % | 18.43 % | 2 | 2 |
| after | 0.30 % | 0.00 % | 15.00 % | 2 | 1 |

The mean halves and one of the two 10 %-class spikes disappears in a 35 s
window. The remaining peak is the first (cold) collection: with the process
list cached for 30 s there is one such peak per 30 s instead of one per 10 s.
The p95 is 0 % because most half-second windows have no work at all.

## What changed

- heartbeat no longer collects a second snapshot (identity/capabilities only);
- process metadata (`name`, path, user, ppid) cached per PID: 5 min in the host
  collector, 30 s in the endpoint monitor;
- the process list itself is collected every 30 s; CPU/RAM/disk/network stay at
  the telemetry cadence (the dashboard chart only uses those).

## Does not prove

- Anything about a customer fleet or a different process count: this is one
  host, ~300 processes, Windows only.
- That 30 s is the right freshness for process forensics; it is the same window
  the triage view uses, and it is a constant that can be lowered if a detection
  needs fresher data.
- The endpoint monitor's per-new-process `Authenticode` and file hash cost:
  those still run once per new process (correctly), and a compile storm will
  still produce a visible spike.
