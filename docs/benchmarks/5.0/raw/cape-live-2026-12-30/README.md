# CAPEv2 live with Windows 11 guest + Kraken adapter — 2026-12-30

Status: **live local lab** (single Windows 11 Enterprise Evaluation guest,
benign batch sample). This is not a malware-family detection claim.

## Guest and cost

The guest is the free Windows 11 Enterprise Evaluation 25H2 image already
provisioned in this lab (`win11-cape.qcow2`, CAPEv2 snapshot `cape_clean`,
4 vCPU, 4 GiB RAM, 60 GiB disk, CAPE Agent 0.27). No paid Windows guest,
cloud sandbox account or license purchase was required for this test.

## Environment

- CAPEv2 installed in WSL2 Ubuntu 24.04 (`/opt/CAPEv2`); services active:
  `cape`, `cape-processor`, `cape-rooter`, `cape-web`, `postgresql`, `mongodb`,
  `suricata`, `tor`. API on `http://127.0.0.1:8100`, result server on
  `192.168.122.1:2042`, libvirt `default` network on `virbr0`, domain
  `cuckoo1` restored from snapshot `cape_clean`.
- WSL2 keeps services alive only while the distro is active; a keepalive
  process was held open for the test window because idle shutdown stopped
  CAPEv2 between early attempts.
- Adapter run: `scripts/cape_live_probe.py` with
  `DETONATION_ENABLED=true`, `DETONATION_PROVIDER=cape`,
  `CAPE_URL=http://127.0.0.1:8100`, `CAPE_MACHINE=cuckoo1`,
  `DETONATION_TIMEOUT_S=420`, `CAPE_POLL_INTERVAL_S=3`.
  The web process never executes the sample; only the CAPE guest does.

## Sample

`sample-live-test.bat` (62 bytes, SHA-256
`42a9b86689946e2a3e392b2eb8985245df9476521ddc419bb9f3f5c123dd629c`):

```bat
@echo off
echo KRAKEN_CAPE_LIVE_2026_12_30
hostname
exit /b 0
```

## Live detonation result — CAPE task #5

- Submitted via the CAPE API; polling saw `pending` then `running` then
  `reported`. Adapter result: `status=completed`,
  `provenance=detonation:cape:5`, `verdict=suspicious`, `score=46`
  (CAPE `malscore` 4.6 × 10).
- SHA-256 in the adapter result and in the CAPE report target matches the
  submitted sample (`42a9b866…629c`); the report artifact is bound by SHA-256
  `fed8e56098a25f4fb1f5fba65bd3f3ed10d342b7f193d5571fc4f2a55d30b9fb`
  (809,194 bytes retrieved; local normalized report snapshot 672,649 bytes).
- Process tree (3 entries): `cmd.exe` (8832, parent 4972) → `cmd.exe`
  (6740, parent 8832) → `HOSTNAME.EXE` (2840, parent 6740). The executed
  batch command and `hostname` prove guest boot, CAPE agent control and
  actual process execution.
- CAPE signatures (7): `queries_locale_api`,
  `antidebug_setunhandledexceptionfilter`, `stealth_timeout`,
  `language_check_registry`, `privilege_elevation_check`,
  `uses_windows_utilities`, `hardware_id_profiling`. DNS history 0; MITRE
  techniques 0. These are generic CAPE signatures on a benign batch, not a
  malware verdict.
- CAPE analysis duration 379 s (CAPE logs: hard timeout 320 s reached because
  the agent became unresponsive after process collection), so
  `info.machine.status` is `failed` even though the task reached `reported`
  and produced a complete report with process tree and signatures. The
  adapter treats the report as completed only after status `reported`,
  successful normalization and SHA binding; the machine-timeout fact is
  recorded here as a limitation, not hidden.

## Failures and limits

- Attempt 1 (task #4) failed with adapter `status=error` because the WSL2
  distro shut down mid-analysis and the API became unreachable
  (`All connection attempts failed`). Its adapter result is preserved under
  `attempt-1-failed/` and was not counted as a success.
- Single Windows 11 Evaluation guest, one snapshot, local WSL2 host; no
  multi-VM CAPE cluster, no live malware family validation, no production
  guest hardening, no Aegis runtime inside the guest.
- Evaluation edition with UAC/Defender real-time disabled for the lab; this
  remains a lab guest only.
- No paid Windows guest or cloud service was used.

## Files

- `kraken-adapter-result.json` — normalized Kraken CAPE adapter result for task #5.
- `cape-report.json` — full CAPE JSON report snapshot for task #5.
- `cape-status.json` — final CAPE status response captured by the probe.
- `probe-summary.json` — short probe summary (hashes, run id, verdict/score).
- `cape-task-log.txt` — CAPE journal excerpt for task #5.
- `sample-live-test.bat` — benign batch sample submitted.
- `attempt-1-failed/` — first attempt that failed when WSL2 shut down.
