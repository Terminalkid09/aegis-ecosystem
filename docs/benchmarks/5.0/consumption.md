# Consumption baseline and optimization (Wave 4 E0/E5)

date: 2026-12-18
commit: working tree on `5.0/w3-closure` (baseline raw values from this host)
image tag: local Docker images running on the dev host
host: Windows 11, Docker Desktop, dev laptop (~430 host processes); local
`aegis-agent.exe` service is active and sends telemetry to the loopback stack,
so the CPU sample is **load-contaminated** and not an idle baseline.
command:
- `docker stats --no-stream` (samples stored in `.tmp/consumption-baseline-1.txt`
  and `.tmp/consumption-baseline-2.txt`, ignored paths)
- `cd aegis-agent && go test ./internal/telemetry/... ./internal/agent/... -count=1`
raw output: `.tmp/consumption-baseline-1.txt`, `.tmp/consumption-baseline-2.txt`
result (baseline, one sample each, before Wave 4 tuning):
`aegis-brain` ~341 MiB / 25–27% CPU; `aegis-postgres` ~267 MiB / 1–2.4%;
`aegis-redis` ~14 MiB / 2–5%; `aegis-caddy` ~16 MiB / 1.4%;
`aegis-frontend` ~7.3 MiB / 0%; `aegis-dnsmasq` ~0.8 MiB / 0.4%.
Sum of resident memory ≈ 646 MiB, already under 800 MB **without Kraken**, but
the CPU target (≤3% idle) is not measurable while the host agent is flooding
the loopback Brain. Agent idle CPU was measured separately in
`agent-idle-cpu.md` (0.07% mean, 0 live CPU spikes after the ETW/Ppid fix).
does not prove: an idle stack measurement on a quiet host, battery drain, or
Kraken-without-lab cost. Missing input: a quiet host where the local agent
service can be stopped, plus a 1-hour laptop battery run.

## Wave 4 tuning applied

- `BRAIN_WORKERS` default remains 2 in `.env.example` for the multiprocess
  metrics contract (W0/T1); compose exposes it so a light lab can use 1.
  No code change is claimed for CPU/memory until a quiet-host before/after pair
  is recorded.
- Kraken remains behind the `kraken` compose profile: `docker compose config`
  without `--profile kraken` contains no Kraken service. Enabling the profile is
  the explicit operator action; the Kraken UI toggle is in Wave 7.
- No measured service was reduced below its existing cap; `check_compose_limits.py`
  keeps every service capped and configurable.

A quiet-host rerun using the same command must replace these baseline rows
before any "≤3% CPU idle" claim is made.
