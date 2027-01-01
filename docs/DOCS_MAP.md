<p align="center">
  <img src="assets/brand/aegis-mark.svg" width="64" height="64" alt="Aegis mark" />
</p>

# Documentation map (WS-D D1)

Status: 2026-12-28, branch `dev` (rows updated for CLI,
monitoring, Kraken/CAPEv2, PACKAGING, architecture READMEs and diagrams 05–06;
original WS-D inventory 2026-12-16). This is the inventory of every file
under `docs/`, the question it answers, its audience and when it was last
verified. "Last verified" is the last git change date unless marked
`2026-12-16 (WS-D)` for files read, run or edited in this pass. A document that
describes a module that no longer exists is a defect; update it with the code
that changes it.

Audiences: **operator** (runs the stack), **developer** (changes code),
**auditor** (checks claims/evidence), **release engineer** (builds/publishes).

## 1. Current documents

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/AI.md` | operator, developer, auditor | Which AI providers exist, what read-only Aegis/Kraken context is sent, how RBAC and cloud opt-in work, and where are citations stored? | 2026-12-21 |
| `docs/AGENT_REPOINT.md` | operator, auditor, developer | How do Go endpoints learn/pin the Brain URL, and how do I move them to a different Brain with a signed, two-person, audited re-point and host-bound re-enrollment? | 2026-12-21 |
| `docs/API_CONTRACTS_5.0.md` | developer, operator, auditor | What are the Brain 5.0 API contracts for session 429, disposition/resolve/remediation, SIEM/ingest and SentinelX/OSINT? | 2026-12-25 |
| `docs/AIRGAPPED_TACTICAL.md` | operator, auditor | How do I run the air-gapped Compose bundle and the tactical store-and-forward agent profile, and what did the drills prove/not prove? | 2026-12-23 |
| `docs/AEGISCTL_CLI.md` | operator, release engineer | How do I use `aegisctl` (start/stop/status/logs/doctor/configure/credentials/setup-token/update), configure Aegis/Kraken/CAPEv2/monitoring, migrate from `ak`, and read exit codes? | 2026-12-21 |
| `docs/MONITORING.md` | operator | How does the shared suite Prometheus/Grafana/Alertmanager stack work, how do I change its bind/URL/ports/password, and how do VPN/company monitoring/Kubernetes integrate? | 2026-12-21 |
| `docs/ARCHITECTURE.md` | developer, auditor | What is the current component map, trust boundary, file-analysis boundary and diagram set? | 2026-12-21 |
| `docs/KRAKEN_DETONATION.md` | operator, auditor | How do I configure CAPEv2/HTTP detonation from CLI or the separate bundle, and what are its professional and lab limits? | 2026-12-21 |
| `docs/KRAKEN_GA_REVIEW_PACK.md` | operator, auditor, release engineer | What are the Deception-lane evidence, reproduction commands and open gates for an independent Kraken 5.0 GA review? | 2026-12-31 |
| `docs/BENCHMARK.md` | auditor, developer | What load methodology and measured numbers exist for 4.x? | 2026-12-03 |
| `docs/DEMO.md` | operator, release engineer | How do I run the isolated demo tenant and the tag-only release tour? | 2026-12-22 |
| `docs/DOCS_MAP.md` | all | Which document answers which question, and where is the single source per topic? | 2026-12-16 (WS-D) |
| `docs/AEGIS_5.0_ACTION_PLAN.md` | developer, operator, release engineer, auditor | What Aegis-only work remains to reach the approved zero-budget 5.0 GA, how can independent agents work without path collisions, and what evidence closes each gate, including false-positive reduction? | 2026-12-25 |
| `docs/AEGIS_CLAIM_MATRIX.md` | developer, operator, release engineer, auditor | Which Aegis 5.0 claims map to implementation, consumer/UI, tests, raw evidence, limits and status (verified/partial/not proven/blocked), and which external inputs block GA? | 2026-12-30 |
| `docs/KRAKEN_5.0_ACTION_PLAN.md` | developer, operator, release engineer, auditor | What Kraken-only work, decisions, scale benchmarks, packaging, operations and evidence are required for the approved zero-budget 5.0 GA? | 2026-12-24 |
| `docs/DPA_TEMPLATE.md` | auditor, operator | What data-processing terms template is available? | 2026-11-24 |
| `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` | developer, operator, release engineer, auditor | What did the static repository audit find, and which runtime limits and historical evidence were recorded? Its dated static findings are supplemented by the later read-only UI observation in `benchmarks/5.0/ui-audit.md`. | 2026-12-25 (supplement link) |
| `docs/EVENT_SCHEMA_V2.md` | developer, auditor | What is the frozen event contract and which fields are additive? | 2026-12-13 |
| `docs/HA.md` | operator, auditor | Which state is shared vs per-process, what topology is proven, and what is not? | 2026-12-16 (WS-D) |
| `docs/KERNEL_AND_DRIVERS.md` | developer, operator | Why eBPF/ETW instead of a driver, and what are the sensor modes/limits? | 2026-12-13 |
| `docs/KUBERNETES_HA.md` | operator, release engineer | What does the HA-ready Helm chart cover (Aegis only), how do I run/validate it and the kind demo, and how does the Kraken honeypot work? | 2026-12-21 |
| `docs/OIDC.md` | operator | How do I configure SSO, role mapping and break-glass? | 2026-11-20 |
| `docs/OPERATIONS.md` | operator | How do I install, back up, restore, upgrade, retain, monitor and handle 5.0 incidents? | 2026-12-16 (WS-D) |
| `docs/OS_COMPATIBILITY.md` | operator, auditor | Which OS versions/sensors/fallbacks are supported and what is live evidence? | 2026-11-23 |
| `docs/PACKAGING.md` | release engineer, operator | How do I build and install endpoint/server packages, why are Windows server MSIs named `-server`, and how do bundles/CLI/monitoring/CAPEv2 fit? | 2026-12-21 |
| `docs/PERSISTENCE.md` | operator | What restarts after a reboot, what does not, and what is the Docker daemon prerequisite? | 2026-11-23 |
| `docs/PILOT_RUNBOOK.md` | operator | How do I run a pilot deployment, acceptance and the 5.0 additions? | 2026-12-16 (WS-D) |
| `docs/PLAN_4.4.md` | developer, auditor | What was the 4.4 plan and its decisions? | 2026-11-30 |
| `docs/PLAN_5.0.md` | all | What is the 5.0 scope, wave plan, gates and not-allowed claims? | 2026-11-30 |
| `docs/PRIVACY.md` | auditor, operator | What data is collected/stored and what privacy boundaries apply? | 2026-11-24 |
| `docs/PRODUCTION_VALIDATION.md` | auditor, operator | What can the repository prove, what is an operator input, and where is each number? | 2026-12-16 (WS-D) |
| `docs/RELEASE_NOTES_5.0.0_DRAFT.md` | release engineer, gatekeeper | What is the draft 5.0.0 note (proven/not proven/operator input) pending approval? | 2026-12-16 (WS-D) |
| `docs/RELEASES.md` | release engineer, auditor | What was published for each tag and why does each asset exist? | 2026-12-16 (WS-D) |
| `docs/RELEASE_GATE_4.3.md` | auditor, release engineer | What was green/remaining for the 4.3 gate and which claims were allowed? | 2026-12-12 |
| `docs/RELEASE_POLICY.md` | release engineer, auditor | Which lines are supported, how are artifacts retained, and what are the update/downgrade rules? | 2026-11-23 |
| `docs/RELEASE_SIGNING.md` | release engineer, operator | How are packages/checksums signed and verified? | 2026-11-23 |
| `docs/ROADMAP_LIVE_VALIDATION.md` | auditor, developer | What was the 4.3 live-validation decision record (5.0 points to PLAN_5.0)? | 2026-12-16 (WS-D) |
| `docs/SECRETS.md` | operator | How do file/Docker/Kubernetes/Vault secrets work and fail closed? | 2026-11-20 |
| `docs/SENTINELX_OSINT.md` | operator, developer, auditor | Which OSINT sources/inputs are used, and how do provenance, freshness/TTL, errors, confidence and privacy work? | 2026-12-25 |
| `docs/SOC_INVESTIGATION_HUNTING.md` | developer, operator, auditor | Which SOC L2 APIs cover alert investigation, normalized entity pivots, saved queries and the hunting workspace, and what are their limits and draft-only guarantees? | 2026-12-31 |
| `docs/SIEM_CAPABILITY_GAPS.md` | developer, operator, auditor | Which SIEM capabilities are missing or partial after the SOC workbench, and what are the proposed priority slices and limits? | 2026-12-31 |
| `docs/UPDATE_SECURITY.md` | operator, developer, auditor | How does the 5.0 agent remote update verify signature/provenance, integrity and authorization, apply atomically, block downgrade/replay, recover after reboot and roll back, and which host tests remain? | 2026-12-28 |
| `docs/THREAT_MODEL.md` | auditor, developer | What are the assets, trust boundaries and mitigations? | 2026-11-21 |
| `docs/YARA_FEEDS.md` | operator | How do signed YARA feeds, key rotation and fail-closed import work? | 2026-11-20 |
| `docs/youtrack_tickets.csv` | developer, auditor | Which YouTrack tickets were tracked for the 4.x work? | 2026-11-20 |

### Component and bundle READMEs (outside `docs/`)

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `aegis-brain/README.md` | developer, operator | What does Brain own, where is its code, how do I test it and which trust boundaries apply? | 2026-12-21 |
| `frontend/README.md` | developer, operator | Which pages exist, how do API/origins/session work, how do I build, test and capture Kraken screenshots? | 2026-12-21 |
| `services/kraken/README.md` | developer, operator | How is Kraken laid out, exposed, sandboxed and accessed, and where are its diagrams/screenshots? | 2026-12-21 |
| `packaging/server/aegis/README.md` | operator | What is in the Aegis-only server bundle and what is deliberately excluded? | 2026-12-21 |
| `packaging/server/kraken/README.md` | operator | What is in the Kraken-only server bundle and how does it join Aegis/CAPEv2? | 2026-12-21 |
| `packaging/server/aegis-suite/README.md` | operator | What is in the combined Aegis Suite bundle, including shared monitoring and agent artifacts? | 2026-12-21 |
| `packaging/cape/README.md` | operator | How does the separate optional CAPEv2 bundle attach to Kraken? | 2026-12-21 |

## 2. Runbooks and OS validation

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/runbooks/README.md` | operator | Which incident runbook do I open? | 2026-11-24 |
| `docs/runbooks/agent-compromised.md` | operator | What do I do when an endpoint agent is compromised? | 2026-11-24 |
| `docs/runbooks/backup-restore.md` | operator | How do I restore a backup safely? | 2026-11-24 |
| `docs/runbooks/brain-compromised.md` | operator | What do I do when the Brain is compromised? | 2026-11-24 |
| `docs/runbooks/kraken-compromised.md` | operator | What do I do when Kraken is compromised? | 2026-11-24 |
| `docs/runbooks/malware-escape.md` | operator | What do I do if malware escapes the sandbox? | 2026-11-24 |
| `docs/os-validation/README.md` | auditor | Which OS validation evidence exists? | 2026-11-24 |
| `docs/os-validation/NOT-RUN.md` | auditor | Which OS validation runs were not executed and why? | 2026-11-24 |

## 3. Diagrams

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/diagrams/README.md` | developer, auditor | Which diagrams exist, what question does each answer, what is deliberately not shown, and how are they exported? | 2026-12-21 |
| `docs/diagrams/01-aegis-kraken.drawio` + `.svg` + `.png` | developer, auditor | Components of Aegis + Kraken and the single Kraken → Aegis channel | 2026-12-21 (re-exported) |
| `docs/diagrams/02-kraken-standalone.drawio` + `.svg` + `.png` | developer, auditor | Kraken upload → static/detonated report without Aegis | 2026-12-21 (re-exported) |
| `docs/diagrams/03-kraken-to-aegis.drawio` + `.svg` + `.png` | developer, auditor | Signed event delivery with Brain down | 2026-12-21 (re-exported) |
| `docs/diagrams/04-command-queue.drawio` + `.svg` + `.png` | developer, auditor | Enqueue → ack and crash-before-ack redelivery | 2026-12-21 (re-exported) |
| `docs/diagrams/05-deployment-monitoring.drawio` + `.svg` + `.png` | developer, auditor, operator | Agent/Brain telemetry, Prometheus scrape, VPN/company monitoring, Kubernetes chart and CAPEv2 boundaries | 2026-12-21 |
| `docs/diagrams/06-firewall-dns-policy.drawio` + `.svg` + `.png` | developer, auditor, operator | Firewall/DNS policy approval, command delivery, device ack, direct providers and TTL rollback | 2026-12-21 (new) |

## 4. 5.0 evidence (`docs/benchmarks/5.0/`)

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/benchmarks/5.0/README.md` | auditor | How is the 5.0 evidence tree organised? | 2026-11-30 |
| `docs/benchmarks/5.0/index.md` | auditor | Which evidence file backs which claim? | 2026-11-30 |
| `docs/benchmarks/5.0/baseline.md` | auditor | What are the measured baseline sizes and open rows? | 2026-11-30 |
| `docs/benchmarks/5.0/shared-state.md` | auditor | What is shared across workers and what did the Redis drill prove? | 2026-12-06 |
| `docs/benchmarks/5.0/raw/redis-ha-drill.json` | auditor | What were the raw Redis replica/dedup drill results? | 2026-12-06 |
| `docs/benchmarks/5.0/raw/enroll-drill.json` | auditor | What were the raw enrollment rate-limit drill results? | 2026-11-30 |
| `docs/benchmarks/5.0/raw/metrics-probe.json` | auditor | What were the raw multi-worker metrics probe results? | 2026-11-30 |
| `docs/benchmarks/5.0/metrics-multiprocess.md` | auditor | Do metrics stay consistent with multiple workers? | 2026-11-30 |
| `docs/benchmarks/5.0/sensor-inventory.md` | auditor, developer | What does each sensor file cost and which modes exist? | 2026-12-13 |
| `docs/benchmarks/5.0/s2-windows-etw-burst.md` | auditor | Did elevated ETW recover the process burst? | 2026-12-12 |
| `docs/benchmarks/5.0/agent-idle-cpu.md` | auditor | What changed in idle CPU before/after? | 2026-12-06 |
| `docs/benchmarks/5.0/router.md` | auditor | What builds and budgets exist for the router profile, and what is open? | 2026-12-13 |
| `docs/benchmarks/5.0/flow-capture.md` | auditor, developer | What is the flow-capture design, caps and phase-1 evidence? | 2026-12-13 |
| `docs/benchmarks/5.0/legacy-references.md` | auditor | What legacy references remain and what is the burn-down? | 2026-12-03 |
| `docs/benchmarks/5.0/ui-audit.md` | auditor, developer, operator | Which screens exist, what was rebuilt, what are the measured UI numbers, and what alert/network-data quality issues were observed in the read-only live UI? | 2026-12-25 |
| `docs/benchmarks/5.0/network-policy.md` | auditor, operator | What is the network-policy design/provider evidence? | Open PR #37 (not on this branch) |
| `docs/benchmarks/5.0/kraken-lab.md` | auditor, operator | What is the Kraken native lab evidence, schema v2 and multi-host design? | 2026-12-23 |
| `docs/benchmarks/5.0/ueba.md` | auditor, developer | What does the UEBA exporter, Redis baseline and evaluator prove, and what remains lab-only? | 2026-12-22 |
| `docs/benchmarks/5.0/advanced-profiles.md` | auditor, operator | What did the advanced profiles closure prove for Time Machine/context, air-gapped/tactical profiles and consolidated scale/HA references? | 2026-12-23 |
| `docs/benchmarks/5.0/brain-resolve-truth.md` | auditor, developer | How do Brain alerts and incidents require verified remediation before resolve/closure, and what did the live E2E prove? | 2026-12-25 |
| `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` | auditor, developer | What did the Brain detection-quality, SentinelX/OSINT, SIEM reliability and alert disposition phase prove and not prove? | 2026-12-25 |
| `docs/benchmarks/5.0/brain-phase3-remediation-contracts-siem.md` | auditor, developer | What did the phase-3 rate-limit, remediation, SIEM load/retention and contract work prove, and which GA gates remain open? | 2026-12-25 |

## 5. Archive (dated history, not current reference)

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/archive/README.md` | developer | Why do archived files exist and how should they be read? | 2026-11-20 |
| `docs/archive/ARCH_REVIEW.md` | developer, auditor | What was the modular-monolith review and its measurements? | 2026-12-16 (WS-D, linked to ARCHITECTURE) |
| `docs/archive/ARCHITECTURE_AEGIS_KRAKEN.md` | developer, auditor | What was the 2026-11-19 workspace architecture description? | 2026-12-16 (WS-D, SVG embeds) |
| `docs/archive/ANALISI_AEGIS_KRAKEN_v4.md` | auditor | What was the v4 analysis? | 2026-11-20 |
| `docs/archive/PLAN_AEGIS_KRAKEN_HANDOFF.md` | developer | What was the handoff plan? | 2026-11-20 |
| `docs/archive/PLAN_POST_4.3.md` | developer | What was the post-4.3 plan? | 2026-11-20 |
| `docs/archive/PLAN_V4.2.md` | developer | What was the v4.2 plan? | 2026-11-20 |
| `docs/archive/PLAN_V4.3.md` | developer | What was the v4.3 plan? | 2026-11-20 |
| `docs/archive/RISK_MATRIX.md` | auditor | What was the archived risk matrix? | 2026-11-20 |
| `docs/archive/ROADMAP.md` | auditor | What was the older long-term roadmap? | 2026-11-20 |
| `docs/archive/TRADEMARK_RESEARCH.md` | auditor | What was the trademark research? | 2026-11-20 |
| `docs/archive/benchmarks-4.3/DEEP_SIMULATION.md` | auditor | What was the 4.3 deep simulation result? | 2026-12-03 |
| `docs/archive/benchmarks-4.3/detection-quality.md` | auditor | What was the 4.3 synthetic detection baseline? | 2026-12-03 |
| `docs/archive/benchmarks-4.3/link-load-50k.md` | auditor | What was the 4.3 Link 50k load result? | 2026-12-03 |

## 6. 5.0 plan and ledger (`docs/PLAN_5.0/`)

| File | Audience | Question it answers | Last verified |
|---|---|---|---|
| `docs/PLAN_5.0/STATUS.md` | all | Which tasks are done/blocked and what is the exact check? | 2026-12-17 (WS-D/WS-K/DQ6 updates on PRs #43–#46) |
| `docs/PLAN_5.0/CONTRACTS.md` | developer, gatekeeper | What are the frozen contracts C1–C11? | 2026-12-13 |
| `docs/PLAN_5.0/ACTION-PLAN-REMAINING.md` | gatekeeper | What remains across streams and waves? | 2026-12-16 |
| `docs/PLAN_5.0/CLOSE-W0-W1.md` | gatekeeper | What closed W0/W1 and what evidence is required? | 2026-12-02 |
| `docs/PLAN_5.0/W0-action-plan.md` | gatekeeper | What was the W0 plan? | 2026-11-30 |
| `docs/PLAN_5.0/W0-evidence-foundation.md` | gatekeeper | What was the W0 evidence brief? | 2026-11-30 |
| `docs/PLAN_5.0/W1-action-plan.md` | gatekeeper | What was the W1 plan? | 2026-12-01 |
| `docs/PLAN_5.0/WS-A-aegis-backend.md` | developer | What is the WS-A brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-C-cleanup.md` | developer | What is the WS-C brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-D-docs.md` | developer | What is the WS-D brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-DT-detection.md` | developer | What is the WS-DT brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-G-aegis-agent.md` | developer | What is the WS-G brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-H-honeytokens.md` | developer | What is the WS-H brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-K-kraken-backend.md` | developer | What is the WS-K brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-L-legacy-removal.md` | developer | What is the WS-L brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-N-network-visibility.md` | developer | What is the WS-N brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-P-packaging.md` | developer | What is the WS-P brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-Q-evidence.md` | developer | What is the WS-Q brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-R-flow-visibility.md` | developer | What is the WS-R brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-S-sensors.md` | developer | What is the WS-S brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-SA-security-aegis.md` | developer | What is the WS-SA brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-SK-security-kraken.md` | developer | What is the WS-SK brief? | 2026-11-30 |
| `docs/PLAN_5.0/WS-U-frontend.md` | developer | What is the WS-U brief? | 2026-11-30 |

## 7. D2 — one source of truth per topic

| Topic | Single source | Decision / change |
|---|---|---|
| 5.0 plan and gates | `docs/PLAN_5.0.md` + `docs/PLAN_5.0/STATUS.md` | `ROADMAP_LIVE_VALIDATION.md` is the 4.3 decision record; its Phase 4 now points to `PLAN_5.0.md` instead of restating 5.0 scope. |
| Measured numbers | `docs/benchmarks/5.0/` (index in `index.md`) | `PRODUCTION_VALIDATION.md` links to the evidence index and states what is proven; it no longer duplicates measured numbers. |
| Build vs published artifacts | `PACKAGING.md` (how to build/install) and `RELEASES.md` (what was published and why) | Each top section names the other; no duplicated asset tables. |
| HA | `docs/HA.md` + `benchmarks/5.0/shared-state.md` | `HA.md` states the proven same-host topology and links the drill; multi-host remains unproven. |
| Architecture | `docs/ARCHITECTURE.md` | Promoted stable parts of `archive/ARCH_REVIEW.md` and `archive/ARCHITECTURE_AEGIS_KRAKEN.md`; both archive files link to the current reference and remain dated history. |
| Diagrams | `docs/diagrams/*.drawio` + `scripts/generate_diagrams.py` | `.drawio` is the only edit point; `.svg` is embedded; `.png` is a 2× raster fallback only. |
| Release notes | `CHANGELOG.md` (gatekeeper) | `RELEASE_NOTES_5.0.0_DRAFT.md` is a draft only; the gatekeeper approves final wording and writes `CHANGELOG.md`. |
| Incident procedures | `docs/OPERATIONS.md` §13 + `docs/runbooks/` | 5.0 additions (profiles, policy approval, metrics, soak, wrong-scope firewall, capture session) live in OPERATIONS §13; PILOT_RUNBOOK §12 is the pilot checklist. |
| AI Chat context, privacy and citations | `docs/AI.md` | Read-only snapshot, role scope, cloud per-request opt-in, citation persistence and API contract live only here. |
| Agent Brain URL, pinning and re-point | `docs/AGENT_REPOINT.md` | Endpoint bundle/MDM URL source, identity pin, signed `REPOINT_BRAIN` API/agent flow, host-bound token staging, rollback and enterprise DNS/LB guidance live only here. |

## 8. D3 — commands verified in this pass

Run on Windows 11 / Git Bash, repo root, 2026-12-17, on branch
`5.0/ws-d-final` unless noted. Exit status is the actual command status.

| Command | Exit | Result / note |
|---|---|---|
| `bash scripts/ws_check.sh d` | 0 | `docs-links ok`; 1 ok, 0 failed, 0 skipped |
| `python scripts/generate_diagrams.py --render` | 0 | 4 `.drawio` written, 4 SVG + 4 PNG rendered with draw.io CLI; Link edge/note gone |
| `python scripts/generate_diagrams.py --help` | 0 | usage printed |
| `python scripts/check_compose_limits.py` | 0 | `compose limits check PASS (env overrides + RDP overlay port)` |
| `python scripts/persistence_check.py` | 0 | `{"passed": true, "failures": []}` (static mode; live reboot not run) |
| `python scripts/signing_preflight.py --profile all` | 1 | expected: 4 operator secrets missing (`AEGIS_WINDOWS_PFX_BASE64`, `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID`) |
| `python scripts/soak_7d.py --help` | 0 | usage printed; formal soak not run |
| `python scripts/pilot_soak.py --help` | 0 | usage printed; live soak not run |
| `python scripts/demo.py --help` | 0 | usage printed; tag-only tour not run |
| `python scripts/api_smoke.py --help` | 0 | usage printed; live smoke not run in this pass |
| `python scripts/detection_quality_corpus.py --help` | 0 | usage printed; lab corpus run recorded on WS-DT PR #45 |
| `python scripts/ap126_evidence.py --help` | 0 | usage printed; no authorized sample/lab supplied |
| `node frontend/scripts/check-contrast.mjs` | 0 | PASS 38 pairs WCAG AA |
| `grep -rnE '!\[.*\]\([^)]*\.png' docs README.md UPGRADING.md SECURITY.md` | 1 | 0 embedded PNGs (no matches) |

### Command-block inventory

Every fenced command block in owned current docs (`docs/` excluding
`docs/archive/` and `docs/PLAN_5.0/`, plus `README.md`, `UPGRADING.md`,
`SECURITY.md`) is counted below: 111 blocks across 28 files. Blocks were
executed in this pass when the table above lists the command; every other
block is deliberately marked **not runnable here** with the missing host,
credential, destructive action or artifact. Blocks in code languages
(`json`/`yaml`/`http` etc.) are configuration or protocol payloads, not
commands, and are not counted.

| Document | Blocks | Status in this pass |
|---|---|---|
| `README.md` | 4 | Not runnable here: clone/setup update need network/live install; demo needs a running stack + API key; Brain tests need disposable Postgres/Redis (CI covers) |
| `UPGRADING.md` | 3 | Not runnable: requires published 5.0 release artifacts/tag (5.0 not released) |
| `docs/AEGISCTL_CLI.md` | 11 | Not runnable: needs installed `.deb`/`.msi`, root/systemd or UAC Windows host |
| `docs/BENCHMARK.md` | 1 | Not run here: lab benchmark, needs running stack; measurements belong to benchmark evidence |
| `docs/DEMO.md` | 1 | Not runnable: destructive cleanup against a live database |
| `docs/HA.md` | 2 | Not runnable: guarded HA overlay and failure drill (destructive, needs lab stack) |
| `docs/OPERATIONS.md` | 11 | Not runnable: live stack/secrets/backups; restore/purge are destructive and guarded |
| `docs/PACKAGING.md` | 17 | Not runnable: Windows wix/UAC, operator signing keys, Linux/RPM/OPKG packaging hosts |
| `docs/PERSISTENCE.md` | 12 | Not runnable: live kill/reboot/WSL/elevated hosts; static `persistence_check.py` verified above |
| `docs/PILOT_RUNBOOK.md` | 10 | Not runnable: pilot host, credentials, UAC/MDM/operator inputs |
| `docs/PRODUCTION_VALIDATION.md` | 5 | Not runnable: DR drill, multi-host HA, authorized AP-126 sample, operator AP-127 corpus |
| `docs/RELEASES.md` | 1 | Not runnable: no published 5.0 tag/release |
| `docs/RELEASE_SIGNING.md` | 4 | Not runnable: operator private signing keys absent |
| `docs/SECRETS.md` | 4 | Not runnable: writes secret files / live Vault / admin bootstrap |
| `docs/YARA_FEEDS.md` | 3 | Not runnable: signed feed keys and live Brain credentials absent |
| `docs/benchmarks/5.0/baseline.md` | 1 | Not rerun: live images/lab; evidence already recorded |
| `docs/benchmarks/5.0/detection-baseline.md` | 1 | Verified on WS-DT PR #45 lab corpus; not rerun here (corpus is on PR #45) |
| `docs/benchmarks/5.0/honeytoken-mechanisms.md` | 4 | Not rerun: lab stack/image and Windows build host; measurements recorded in WS-H PR #43 |
| `docs/benchmarks/5.0/legacy-references.md` | 1 | Not rerun: historical recount with placeholder extensions |
| `docs/benchmarks/5.0/metrics-multiprocess.md` | 1 | Not rerun: needs rebuilt stack and live metrics probe |
| `docs/benchmarks/5.0/network-policy.md` | 3 | Not rerun: nft/root, live pfsense/AWS endpoints, privileged container; evidence in WS-N PR #42 |
| `docs/benchmarks/5.0/s2-windows-etw-burst.md` | 2 | Not run: Windows ETW toolchain/elevated `logman` |
| `docs/benchmarks/5.0/shared-state.md` | 1 | Not rerun: live stack Redis drill |
| `docs/diagrams/README.md` | 2 | `generate_diagrams.py --render` verified above (exit 0); manual draw.io example uses the same CLI path, not typed separately |
| `docs/os-validation/README.md` | 2 | Not runnable: preflight needs the target Linux/macOS/Windows host |
| `docs/runbooks/agent-compromised.md` | 1 | Not runnable: live incident actions |
| `docs/runbooks/backup-restore.md` | 1 | Not runnable: destructive restore needs disposable DB and backup |
| `docs/runbooks/brain-compromised.md` | 1 | Not runnable: live incident isolation/backup |
| `docs/runbooks/kraken-compromised.md` | 1 | Not runnable: live incident stop/quarantine |

`docs/PLAN_5.0/` has 3 further fenced command blocks (CLOSE-W0-W1, W0/W1
action plans); they are gatekeeper plan records, outside WS-D ownership, and
are not operator runbooks. `SECURITY.md` has no fenced command block. Archived
docs under `docs/archive/` are dated history and excluded.

## 9. D5 — diagram inventory and re-export status

| Diagram | Question | Source | Embedded in | Re-export |
|---|---|---|---|---|
| 01 Aegis + Kraken | Which components exist and which single channel connects Kraken to Aegis? | `docs/diagrams/01-aegis-kraken.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-21 |
| 02 Kraken standalone | How does a sample reach a static/detonated report without Aegis? | `docs/diagrams/02-kraken-standalone.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-21 |
| 03 Kraken → Aegis | How does a signed event reach Aegis when the Brain is down? | `docs/diagrams/03-kraken-to-aegis.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-21 |
| 04 Command queue | What happens between enqueue and ack, including crash before ack? | `docs/diagrams/04-command-queue.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-21 |
| 05 Deployment monitoring | How do agents, Prometheus, VPN/company monitoring, Kubernetes and CAPEv2 connect? | `docs/diagrams/05-deployment-monitoring.drawio` | `docs/ARCHITECTURE.md`, `docs/MONITORING.md`, `docs/diagrams/README.md` | 2026-12-21 |
| 06 Firewall and DNS policy | How does a policy move from approval to delivery, ack and rollback? | `docs/diagrams/06-firewall-dns-policy.drawio` | `docs/ARCHITECTURE.md`, `docs/benchmarks/5.0/network-policy.md`, `docs/diagrams/README.md` | 2026-12-21 |

No current document embeds a `.png`; the PNGs remain as 2× raster fallbacks
with the reason stated in `docs/diagrams/README.md`. No diagram contains a
measured number. The sources and exports were regenerated on 2026-12-21 from
`scripts/generate_diagrams.py`; the generator no longer emits the legacy Link
edge/note (removed 4.3 gateway). Flow capture internals and the multi-host
Kraken lab remain deliberately not drawn and are listed in each diagram's
"deliberately not shown" caption. Header version/date updated to `5.0.0` /
`2026-12-21`; diagram 06 now covers the policy path. Any future subject change
edits the generator and re-exports.

## 10. D7 — release notes draft

`docs/RELEASE_NOTES_5.0.0_DRAFT.md` is the draft `5.0.0` note with the 4.3
structure (what is proven, what is not, what needs operator input) plus the
not-allowed claims list. It is based on `CHANGELOG.md` `[Unreleased]` and the
5.0 workstream PRs; the 2026-12-17 update adds the WS-DT lab corpus result with
its explicit lab-only limit (not a production detection rate), updates the
AP-127 operator input to mean a real operator corpus, and lists WS-N/H/U/D/DT/K
PRs. The gatekeeper approves the final wording and writes `CHANGELOG.md`;
`CHANGELOG.md` was not modified by WS-D.

## 11. Known gaps (named)

- Live device policy apply, live packet capture, multi-host failover, real
  signing, MDM tenant, AP-126/AP-127 on real samples/corpus and the formal
  seven-day soak remain operator inputs or open gates, not documentation
  defects. The WS-DT lab corpus is checked in and is not a production claim.
- `docs/PLAN_5.0/**` briefs are gatekeeper-owned; stream blocks in
  `docs/PLAN_5.0/STATUS.md` are updated by the owning stream.
