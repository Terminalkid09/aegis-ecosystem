# CAPEv2 live with Windows 11 guest + Kraken adapter — 2026-12-20

Status: **live local lab** (single Windows 11 guest, benign test samples).
This is not a malware-family detection claim.

## Environment

- CAPEv2 installed in WSL2 Ubuntu 24.04 (`/opt/CAPEv2`); services active:
  `cape`, `cape-processor`, `cape-rooter`, `cape-web`, `postgresql`, `mongodb`,
  `suricata`, `tor`. API on `http://127.0.0.1:8100`, result server on
  `192.168.122.1:2042`.
- Guest: Windows 11 Enterprise Evaluation 25H2 (build 26100), 4 vCPU, 4 GiB RAM,
  60 GiB qcow2 (`/var/lib/libvirt/images/win11-cape.qcow2`), libvirt domain
  `cuckoo1` on the `default` NAT network, static IP `192.168.122.105`.
- UEFI: OVMF loaded as `type='rom'` (`/usr/share/ovmf/OVMF.fd`) without pflash,
  because libvirt refuses internal snapshots on pflash-based firmware. The
  guest boots Windows from disk and the snapshot works with this setting.
- Guest tools: Python 3.14 (`C:\Program Files\Python314\python.exe`) and CAPE
  Agent 0.27 (`C:\ProgramData\RuntimeBroker.pyw`, HTTP port 8000); scheduled
  task `RuntimeBroker` is `Ready`; UAC/Defender real-time disabled for the lab.
- Snapshot: `cape_clean` created 2026-12-20 15:53:39 +0100, state **running**.
  `conf/kvm.conf`: `snapshot = cape_clean`, `tags = win11`, `arch = x64`;
  `conf/cuckoo.conf`: resultserver `ip = 192.168.122.1`, `port = 2042`.

## Live detonation results

### Task #1 — `eicar.com` (68 bytes, package auto)

- Submitted via CAPE API, status `reported`; info duration 46 s; log:
  `Guest is running CAPE Agent 0.27 (id=cuckoo1, ip=192.168.122.105)` and
  `Analysis completed successfully`.
- SHA-256 matches `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`.
- `processes: []`, `signatures: []`, `malscore: 0.0`: the 68-byte `.com` is not
  executable on 64-bit Windows 11; this task proves guest boot, agent control
  and report retrieval, not process execution.

### Task #2 — `live-test.bat` (`package=batch`)

Benign batch: `@echo off / echo CAPE_LIVE_BAT_OK / whoami / ping -n 2 127.0.0.1 >nul`.

- Status `reported`; info duration 272 s; SHA-256
  `3e95babde94a36f6a55a7651316bbb3d946342740f13e97542e75083c943a0db`.
- Processes (4): `cmd.exe` (4928) -> `cmd.exe` (772) -> `whoami.exe` (6484)
  and `PING.EXE` (7680).
- Executed commands: `C:\WINDOWS\system32\cmd.exe /K ...live-test.bat`,
  `whoami`, `ping -n 2 127.0.0.1`, `PING.EXE ...`.
- CAPE result: `malscore` 5.4; 7 signatures:
  `queries_locale_api`, `antidebug_setunhandledexceptionfilter`,
  `language_check_registry`, `privilege_elevation_check`,
  `suspicious_ping_use`, `uses_windows_utilities`, `hardware_id_profiling`.

### Kraken adapter (`DETONATION_PROVIDER=cape`) live

- Ran `detonate_sample()` from `services/kraken/app/services/detonation.py`
  against the live CAPE API with a benign batch sample
  (`CAPE_URL=http://127.0.0.1:8100`, `CAPE_MACHINE=cuckoo1`,
  `CAPE_POLL_INTERVAL_S=3`, `DETONATION_TIMEOUT_S=420`).
- Result: `status=completed`, `provenance=detonation:cape:3`,
  `verdict=suspicious`, `score=54` (CAPE malscore 5.4 x 10),
  `process_tree` 4 entries (`cmd.exe`, `cmd.exe`, `whoami.exe`, `PING.EXE`),
  `behavior` 7 entries, `dns_history` 0, `mitre` 0, SHA-256 matches
  `8f3d5d9bf216dc4bb21edcc14d8b975da5078824cc52e7a5a85982a15340a428`.

## Files

- `cape-eicar-report.json` — full CAPE JSON report, task 1.
- `cape-bat-report.json` — full CAPE JSON report, task 2 (765 KiB).
- `kraken-adapter-result.json` — normalized Kraken adapter result.
- `cape-task-log.txt` — CAPE journal excerpt for tasks 1 and 2.
- `windows11-desktop.png` — guest desktop after disk boot.

## Limits

- One guest, one snapshot, local WSL host; no multi-VM CAPE cluster, no live
  malware family validation, no production Windows image hardening.
- Guest is an evaluation edition with UAC/Defender real-time disabled so the
  agent and samples can run; it is a lab guest only.
- Task 2 duration was 272 s (batch analysis reached the CAPE analysis timeout);
  EICAR `.com` did not execute on 64-bit Windows 11.
- CAPEv2 API is bound to `127.0.0.1:8100` in WSL; the Windows host reached it
  through localhost forwarding for the Kraken adapter test.
