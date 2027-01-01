# Detection rules matrix — 5.0 (Session 04 evidence)

Status: **local operational evidence + lab-only / regression-only**. This
file is a rule-by-rule traceability table for the static rules; it is **not**
a general production precision/recall claim. A redacted local 24h operational
corpus is now versioned (`docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z`,
75,305 rows, `capture_complete=true`) with provenance/checksum, and the local
`ap127_evidence.py --enforce` gate exits 0. Limits remain: single laptop, only
3 simulated malicious rows, 1,086 benign-row false positives and precision
0.0028. See `detection-baseline.md` for corpus hashes, split methodology,
per-rule TP/FP counts and limits.

## Static rules (`aegis-brain/app/rules/rule_definitions.py`)

Every rule is exercised by positive and negative cases in
`aegis-brain/tests/test_detection_rules.py`; catalog/allowlist metadata is
covered by `aegis-brain/tests/test_rule_catalog.py`. All rules are pure
in-process checks over normalized fields (low cost, no network/DB call).
Coverage labels describe the sensor fields required, not measured OS-specific
accuracy: the lab corpus mixes Windows/Linux/network rows but has no per-OS
operator evaluation.

| Rule | Name | MITRE | Sev / Conf | Required source/fields | Known FP exceptions (allowlist rationale) | OS coverage | Lab-v1 / corpus-v2 result |
|---|---|---|---|---|---|---|---|
| AEGIS-S001 | Known Attack Tool | T1204 | CRITICAL / high | `PROCESS_CREATED` process_name | Authorized admin/pentest tooling; lab allowlist | Windows/Linux names | TP in both corpora, FP 0 |
| AEGIS-S002 | Suspicious Parent-Child | T1204 | CRITICAL / high | `PROCESS_CREATED` process_name + parent_process_name | CI builds via interpreter; approved Office macro automation | Windows/Linux lineage | TP in both corpora, FP 0 |
| AEGIS-S003 | Malware Family | T1204 (varies) | HIGH / high | `PROCESS_CREATED` process_name | Names containing trojan/miner/ransom in non-executable context; license managers | Windows/Linux names | TP in both corpora, FP 0 |
| AEGIS-S004 | Suspicious Execution Path | T1059 | HIGH / medium | `PROCESS_CREATED` process_path | Installers using %TEMP%; browser update helpers; approved staging dirs | Windows/Linux paths | TP in both corpora, FP 0 |
| AEGIS-S005 | Privilege Escalation | T1134 | HIGH / medium | `PROCESS_CREATED` user + process_name/path | Desktop apps RunAs; kiosk/VDI policies; documented operator profile | Windows/Linux users | TP in both corpora, FP 0 |
| AEGIS-S006 | Double Extension | T1036 | HIGH / high | `PROCESS_CREATED` process/file name | DLP-validated double-extension files; signed documents | Windows/Linux names | TP in both corpora, FP 0 |
| AEGIS-S007 | Encoded Command | T1027 | HIGH / high | `PROCESS_CREATED` command_line | Reviewed admin encoded scripts; signed versioned hashes | Windows/Linux command lines | TP in both corpora, FP 0 |
| AEGIS-S008 | Persistence Path | T1547 | HIGH / medium | `PROCESS_CREATED` process_path | Managed auto-updaters; approved persistence paths | Windows/Linux paths | TP in both corpora, FP 0 |
| AEGIS-S009 | Script Interpreter Abuse | T1059 | MEDIUM / low | `PROCESS_CREATED` process_name | Admin scripting; patch/management interpreters; trust/dev profile downgrade | Windows/Linux interpreters | TP in both corpora, FP 0 |
| AEGIS-S010 | Network Tool in Suspicious Path | T1016 | MEDIUM / low | `PROCESS_CREATED` process_name/path/command_line | Approved monitoring tools from known IPs; change-ticket admin use | Windows/Linux paths | TP in both corpora, FP 0 |
| AEGIS-S011 | DLL Hijacking | T1574 | HIGH / medium | DLL load/module telemetry (module name/path) | Documented side-by-side vendor DLLs; signed vendor DLLs | Windows DLL fields | TP in both corpora, FP 0 |
| AEGIS-S012 | LOLBin Abuse | T1218 | HIGH / medium | `PROCESS_CREATED` process_name/path/command_line | Standard system paths excluded; signed enterprise automation | Windows/Linux paths | TP in both corpora, FP 0 |
| AEGIS-S013 | High Thread Count | T1055 | MEDIUM / low | `PROCESS_CREATED` thread_count | AV/database/browser multithreading; local historical average | Windows/Linux thread count | TP in both corpora, FP 0 |
| AEGIS-S014 | Network Beacon | T1071 | MEDIUM / low | `PROCESS_CREATED` process_name/path/network_connections/command_line | Standard-path clients need download/pipe abuse; approved update endpoints | Windows/Linux + network fields | TP in both corpora, FP 0 (post-fix) |
| AEGIS-S015 | Persistence Autorun | T1547 | HIGH / medium | `PROCESS_CREATED` process_name | Vendors with similar names; inventory software names | Windows/Linux names | TP in both corpora, FP 0 |
| AEGIS-S016 | Autorun Registry Write | T1547.001 | HIGH / high | Registry Run/RunOnce write fields | Signed installers; change-management Run key record | Windows registry telemetry | Schema present; 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S017 | Scheduled Task Creation | T1053.005 | HIGH / high (CRITICAL for interpreter/LOLBin action) | Scheduled-task creation fields | IT maintenance windows; signed management agents; naming convention | Windows task telemetry (Linux cron not claimed) | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S018 | Discovery Commands | T1033 | MEDIUM / medium | `PROCESS_CREATED` command_line | Help-desk triage scripts; login/monitoring scripts | Windows/Linux command lines | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S019 | Security Control Tampering | T1562 | CRITICAL / high | Security service/Defender/firewall control fields | Endpoint management reconfig; help-desk hotfix with change ticket | Windows endpoint controls (Linux coverage not claimed) | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S020 | Event Log Clearing | T1070.001 | CRITICAL / high | Event-log clear/disable fields (`wevtutil cl`, Clear-EventLog, etc.) | Log-rotation jobs with export; disposable lab hosts | Windows event log telemetry | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S021 | Recovery Destruction | T1490 | CRITICAL / high | Backup/shadow-copy/recovery disable fields | Backup software rotating its own catalog; lab rebuild scripts | Windows recovery/shadow-copy telemetry | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |
| AEGIS-S022 | Kernel Module Change | T1547.006 | MEDIUM / medium (removal HIGH) | Kernel module add/remove telemetry (`/proc/modules` diff) | Container/VPN/VM modules (overlay, br_netfilter, tun); removable-media FS modules | Linux kernel module telemetry | 0 TP in corpus-v2 and lab-v1 — coverage gap, rule kept |

Notes:

- No static rule fired on a benign row in corpus-v2 or lab-v1 (FP = 0 in the
  2026-12-29 gate raw files); with only synthetic fixtures this is a
  regression signal, not a production precision claim.
- Zero-hit rules S016–S022 are kept because deleting them would remove
  detections for techniques with no negative evidence in the corpus; their
  input telemetry families are absent from the fixtures. DQ6 requires real
  positive and negative samples for these families before any quality claim.
- `field absent -> rule cannot fire`: host OS/sensor profiles that do not emit
  the required field are a coverage gap, not a quality result.

## Non-static families

| Family | Source/event required | MITRE / severity source | Positive/negative evidence | FP rationale and limits |
|---|---|---|---|---|
| Sigma YAML (20 rules) | Normalized Syslog/Zeek/Suricata/Windows/proxy/firewall events | Rule YAML `level` mapped to severity; rule `tags` MITRE | Compilation/matching tests; not scored by corpus-v2/lab-v1 fixtures | Real sensor rows required per rule; no measured hit count yet |
| Correlation YAML (6 rules) + flow correlation | Multi-event streams in Redis windows; flow `NETWORK_FLOW` rows | Rule metadata severity; alert explanation attribution | DQ5 determinism tests; `test_false_positive_gates.py` (`corr-flow-port-sweep` loopback skip + external fire, `corr-port-sweep` loopback skip + external fire) | Loopback-only sweeps excluded; legitimate external monitoring must be allowlisted by operator/source, not globally suppressed |
| Flow detection adapter (Sigma/correlation over flows) | `NETWORK_FLOW` metadata with timestamps | Rule severity/confidence; `detection_quality` gates | `test_detection_quality.py`, `test_false_positive_gates.py` | Skip loopback, zero-byte, closed-without-payload, truncated/sampled, degraded-sensor flows; no payload/PCAP (C2) |
| UEBA (process/login/rate) | `PROCESS_CREATED`, `AUTH_LOGON`, `NETWORK_FLOW`/DNS events | Event severity with detection profile adjustment and explanation | `test_ueba.py`, `test_false_positive_gates.py`, `docs/benchmarks/5.0/ueba.md` | Lab/LANL-only baseline; local/zero-byte/degraded/truncated flows excluded; rate alert per sustained episode, re-arms after a normal minute; no production claim |
| Resource anomaly (`statistical_anomaly`) | Heartbeat CPU/RAM metrics (`telemetry_report` or Redis path) | MEDIUM single spike, HIGH only with persistence + absolute threshold; host-wide LOW not corroborated | `test_dev_workload_profile.py`, `test_false_positive_gates.py` | Outliers not learned into baseline; episode dedupe emits first anomaly, escalation (MEDIUM→HIGH), suppresses repeats until normal sample/`max_gap`, bounded TTL; host-wide anomaly marked `corroborated=false` |


## Session 04 follow-up — policy parity and explicit unknowns (2026-12-30)

Status unchanged: **lab-only / regression-only**, no production claim, no new
rule, threshold or global suppression.

- The legacy Redis consumer path (`HeuristicEngine.analyze`) now applies the
  same gates as the HTTP telemetry path: canary rules are log-only; known signed
  app paths are suppressed; `TRUSTED_SUPPRESS_RULE_IDS` rules at low confidence
  are suppressed for signed-verified events; agent-helper PowerShell and
  dev-host activity are suppressed only with the existing verified-signature /
  standard-binary / no-abuse-marker conditions. Evidence:
  `tests/test_heuristic_engine.py::test_legacy_consumer_path_suppresses_signed_known_app_noise`
  plus existing `test_false_positive_gates.py` and `test_dev_workload_profile.py`.
- Alert evidence and explanations now state missing fields explicitly
  (`detection_context.evidence_gaps`, `missing_fields`) and represent signature
  trust as tri-state (`identity.trust_state`, `TrustedSigned=unknown/False/True`)
  instead of silently treating an unreported signature as untrusted. Evidence:
  `tests/test_detection_context.py`, `tests/test_alert_explanation.py`,
  `tests/test_alert_policy.py`.
- Offline SENTINELX extraction scans more fields and keeps field provenance;
  provider health and detection coverage expose explicit badges and notes
  (`BLOCKED` for AUD-29-13, `LAB-ONLY`/`DEGRADED` for OSINT). See
  `docs/SENTINELX_OSINT.md` section 10.
