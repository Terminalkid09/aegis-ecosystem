# Detection quality on external real-world data (2026-12-19)

This is the first measurement of the static heuristic engine against data that
is **not** a hand-built fixture: real Sysmon process-creation telemetry from a
goodware workstation and recorded attack scenarios from public datasets.

It does **not** replace the operator/pilot production corpus required by
`detection-baseline.md` §DQ6. It is public external data with scenario-level
labels, replayed statically; no binary was downloaded or executed. Read the
limits section before quoting any number.

## Sources and corpus

Sources are pinned in `raw/detection-quality-real-sources.json`:
`datasets/atomic/windows/**/host/*.zip` files from OTRF Security-Datasets at
commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`; the manifest lists every
file with sha256, bytes, total events and process-creation rows.

| Part | Source | License | Telemetry | Rows |
|---|---|---|---|---:|
| Benign | NextronSystems/evtx-baseline `v0.8.5`, `win7-x86.tgz` (asset sha256 `e755f3cd48f8a3dc8877c46622339cd44fa0929981fcfd79ada63c2bafb62b9f`) | Apache-2.0 | Sysmon EventID 1 from a Windows 7 goodware workstation | 596 |
| Malicious | OTRF Security-Datasets, 114 Atomic Red Team Windows host scenarios | MIT | Sysmon EventID 1 only, one scenario per ZIP | 1,503 |

- OTRF produced 1,674 process-creation rows; **171 rows were skipped** because
  they had no image or command line. The remaining 1,503 rows keep their
  original host, timestamp, parent and command line.
- **Labels are scenario-level and conservative:** every EventID 1 row inside a
  recorded attack scenario is labelled `malicious`, including background
  Windows activity (for example `conhost.exe`, `svchost.exe`, `VSSVC.exe`).
  A harmless background row that no static rule flags is counted as FN.
- The benign side is one workstation on one day (596 rows), so the host-day
  column is a single host-day and cannot be projected to a fleet.
- Events contain only the fields available in EventID 1 (no file/network/
  registry telemetry, no Authenticode signature or publisher field, no
  cross-event correlation).
- Local corpus: `.tmp/real-corpus/real-v1.jsonl`, 2,099 rows, 1,261,768 bytes,
  sha256 `d8dd8f832a8566d32c2cc194bb4c9f2ae3f3335f15983307bf438bb1e42355d4`.
  The derived corpus file is intentionally not committed; the builder
  downloads the pinned sources and produces it deterministically.

## Aggregate results

Rule set: the Brain heuristic engine (`app.rules.heuristic_engine.analyze`)
with its static rules `AEGIS-S001`..`AEGIS-S022`. A row is TP when any rule
fires on a `malicious` row, FP when any rule fires on a `benign` row. The full
summary is in `raw/detection-quality-real-v1.json` (no per-row results; see
`--no-results`).

| Metric | Before fixes | After fixes |
|---|---:|---:|
| TP | 144 | 106 |
| FN | 1,359 | 1,397 |
| FP | 45 | 27 |
| TN | 551 | 569 |
| Recall | 0.0958 | 0.0705 |
| False-negative rate | 0.9042 | 0.9295 |
| False-positive rate | 0.0755 | **0.0453** |
| Precision | 0.7619 | 0.7970 |
| Specificity | 0.9245 | 0.9547 |
| F1 | 0.1702 | 0.1296 |
| MCC | 0.0320 | 0.0467 |
| Scenarios detected (≥1 row with a hit) | 73 / 105 | 71 / 105 |
| Scenario detection rate | 0.6952 | 0.6762 |
| FP per host-day (single benign host-day) | 45.0 | 27.0 |

Gate thresholds used by the CLI: `min_recall=0.95`, `max_fpr=0.05`. After the
fixes the **FPR threshold passes (0.0453 ≤ 0.05)**; **recall fails badly
(0.0705 < 0.95)**, so `--enforce` exits 1 with `AP-127 gate FAILED`. This is
a gate failure, not a pass. The lab-generated corpus still passes its own
gate (all three splits `--enforce` exit 0 after the same rule changes).

Why recall is low: this replay scores only process-creation rules on a corpus
whose malicious side is 1,503 rows, most of which are background/normal
children or techniques that require registry, service, network, file or
credential-access telemetry. The engine detects the **presence** of an
attack scenario (71/105 scenarios have at least one hit), not every process
creation in the scenario. Row-level recall and scenario-level detection are
both reported and neither is a production claim.

## Rule fixes found by this replay

The first run exposed three concrete heuristic problems; they were fixed with
regression tests in `aegis-brain/tests/test_detection_hardening.py`:

1. **`wmic.exe` false positives (`S001`)** — `wmic` is a built-in Windows
   administrative binary. `wmic OS GET SystemDrive /VALUE` was rated CRITICAL
   by name alone. It now only triggers `S001` on abuse markers (`process call
   create`, `/node:`, `shadowcopy delete`, `delete shadows`); normal WMI
   queries are not attack tools.
2. **Windows system interpreters (`S009`)** — `powershell.exe`, `cmd.exe` and
   `rundll32.exe` in `C:\Windows\System32` fired without context. System32/
   SysWOW64 paths are now standard paths; `S009` requires suspicious context
   (`-enc`, `-nop`, download/base64, `comsvcs.dll MiniDump`, etc.). Valid
   signed Windows activity is no longer flagged; `comsvcs.dll`/`minidump`
   keeps the LSASS dump case covered.
3. **Quoted full-path discovery (`S018`)** — `"C:\windows\system32\net.exe"
   user` and `"C:\windows\system32\whoami.exe" /user` did not match `net
   user`/`whoami /all`; quoted paths and `net1` are now normalised and
   `whoami /user` is included. Explorer opening `rundll32.exe
   shell32.dll,OpenAs_RunDLL` (Windows "Open with") is no longer an `S002`
   parent-child alert; without a command line the old test still triggers.

Trade-off: precision and FPR improved (45→27 FP, FPR 7.55%→4.53%), while
recall dropped (144→106 TP) because the removed `S009` alerts were mostly
generic System32 interpreter launches. Scenario detection moved 73→71; two
scenarios relied only on those generic alerts and are now honestly counted as
undetected.

## Per-rule results after fixes

Only these rules fired on this EventID-1 replay; the remaining static rules
need other fields/event types and were not exercised here.

| Rule | Name | Malicious rows fired | Benign rows fired | Precision | Share of TPs |
|---|---|---:|---:|---:|---:|
| AEGIS-S001 | Known Attack Tool | 33 | 0 | 1.000 | 31.1% |
| AEGIS-S002 | Suspicious Parent-Child | 5 | 0 | 1.000 | 4.7% |
| AEGIS-S004 | Suspicious Execution Path | 42 | 27 | 0.609 | 39.6% |
| AEGIS-S005 | Privilege Escalation | 1 | 0 | 1.000 | 0.9% |
| AEGIS-S007 | Encoded Command | 21 | 0 | 1.000 | 19.8% |
| AEGIS-S009 | Script Interpreter Abuse | 21 | 0 | 1.000 | 19.8% |
| AEGIS-S012 | LOLBin Abuse | 24 | 0 | 1.000 | 22.6% |
| AEGIS-S017 | Credential Dumping | 5 | 0 | 1.000 | 4.7% |
| AEGIS-S018 | Discovery Commands | 21 | 0 | 1.000 | 19.8% |
| AEGIS-S019 | Security Control Tampering | 2 | 0 | 1.000 | 1.9% |

Severity after fixes: CRITICAL 44 TP / 0 FP; HIGH 41 TP / 27 FP; MEDIUM 21 TP
/ 0 FP.

**Remaining false positives (27, all `S004`):** legitimate installers and
updaters launched from the user's Downloads folder (`Ninite ... Installer.exe`,
`Firefox Installer.exe`, `winrar-x32-611d.exe`, `vlc-3.0.16-win32.exe`,
`gimp-2.10.30-setup.exe`, `nss...tmp`, etc.). The external data has no
signature/publisher field, so `S004` cannot distinguish a signed installer
from a staged binary. Do not suppress Downloads globally; the real product
path should enrich events with Authenticode signature status and treat a
verified publisher accordingly. That enrichment is not part of this replay.

## Undetected scenarios (34 of 105)

No EventID 1 row in these scenarios produced any heuristic hit:

```
cmd_discover_iexplorer_version_registry
cmd_dumping_ntds_dit_file_volume_shadow_copy
cmd_mshta_vbscript_execute_psh
cmd_netsh_fw_mod_open_ports
cmd_userinitmprlogonscript_batch
covenant_com_wsman_automation
covenant_installutil
covenant_lolbin_wuauclt_createremotethread
covenant_psremoting_command
covenant_sc_query_dcerpc_smb_svcctl
covenant_sharpsc_create_dcerpc_smb_svcctl
covenant_sharpsc_query_dcerpc_smb_svcctl
covenant_sharpsc_start_dcerpc_smb_svcctl
covenant_sharpsc_stop_dcerpc_smb_svcctl
covenant_sharpwmi_create_dcerpc_wmi
empire_dllinjection_LoadLibrary_CreateRemoteThread
empire_find_localadmin_smb_svcctl_OpenSCManager
empire_getsession_dcerpc_smb_srvsvc_NetSessEnum
empire_mimikatz_lsadump_inject_protected_mode
empire_monologue_netntlm_downgrade
empire_persistence_registry_modification_run_keys_standard_user
empire_powerdump_sam_access
empire_powerview_ldap_ntsecuritydescriptor
empire_psinject_PEinjection
empire_shell_dcerpc_smb_service_dll_hijack
msf_record_mic
psh_cmstp_execution_bypassuac
psh_control_panel_execution
psh_hh_local_html_payload
psh_mavinject_dll_notepad
psh_mshta_html_application_execution
psh_register_cimprovider_execute_dll
rdp_interactive_taskmanager_lsass_dump
schtask_modification
```

These are named gaps, not hidden failures. Many are DCOM/WMI/RPC or
in-memory techniques whose observable effects are not EventID-1 process
creates; others (`mavinject`, `netsh advfirewall add rule`, `schtasks
/change`) are candidate static-rule work. Closing them requires new rules
plus positive/negative tests and a rerun; this change does not claim they are
covered.

## Reproduce

```bash
# optional local dependency for reading the Nextron EVTX:
#   .venv315/Scripts/python.exe -m pip install python-evtx
PYTHONPATH=aegis-brain .venv315/Scripts/python.exe \
  scripts/build_real_detection_corpus.py \
  --out .tmp/real-corpus/real-v1.jsonl

PYTHONPATH=aegis-brain .venv315/Scripts/python.exe \
  scripts/detection_quality_corpus.py .tmp/real-corpus/real-v1.jsonl \
  --no-results --json-out docs/benchmarks/5.0/raw/detection-quality-real-v1.json \
  --min-recall 0.95 --max-fpr 0.05

# gate check (expected to fail until recall work is done):
PYTHONPATH=aegis-brain .venv315/Scripts/python.exe \
  scripts/detection_quality_corpus.py .tmp/real-corpus/real-v1.jsonl \
  --no-results --enforce --min-recall 0.95 --max-fpr 0.05
# -> exit 1, "AP-127 gate FAILED"
```

`python-evtx` is installed only in the local `.venv315` for this measurement;
it is not a repository runtime dependency. The builder verifies the Nextron
archive sha256 and the OTRF file hashes against
`raw/detection-quality-real-sources.json`.

## What this supports — and what it does not

Supported:

- On real process-creation telemetry, the measured `S004`/signature gap and
  the specific missed techniques are known; FPR on the sampled goodware
  workstation is 4.53% after fixes (27 alerts over 596 rows, one host-day).
- The heuristic rules produce precise alerts for several families
  (`S001`, `S002`, `S005`, `S007`, `S009`, `S012`, `S017`, `S018`, `S019` had
  no benign hits in this corpus) while scenario coverage is partial.

Not supported:

- Any statement that Aegis detects 95% of attacks, or has a production
  false-positive rate; recall is 7.05% row-level on this conservative replay.
- Anything about network, file, registry, credential or behavioral
  (UEBA/Kraken) coverage; those paths were not scored here.
- Fleet-wide FP per host-day from a single Win7 host-day.
