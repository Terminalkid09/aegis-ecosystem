# Documentation map (WS-D D1)

Status: 2026-12-16, branch `5.0/ws-d-docs`. This is the inventory of every file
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
| `docs/AK_CLI.md` | operator, release engineer | How do I use `ak` (start/stop/status/logs/doctor/configure/update) and its exit codes? | 2026-11-24 |
| `docs/ARCHITECTURE.md` | developer, auditor | What is the current component map, trust boundary and diagram set? | 2026-12-16 (WS-D) |
| `docs/BENCHMARK.md` | auditor, developer | What load methodology and measured numbers exist for 4.x? | 2026-12-03 |
| `docs/DEMO.md` | operator, release engineer | How do I run the isolated demo tenant and the tag-only release tour? | 2026-12-06 |
| `docs/DOCS_MAP.md` | all | Which document answers which question, and where is the single source per topic? | 2026-12-16 (WS-D) |
| `docs/DPA_TEMPLATE.md` | auditor, operator | What data-processing terms template is available? | 2026-11-24 |
| `docs/EVENT_SCHEMA_V2.md` | developer, auditor | What is the frozen event contract and which fields are additive? | 2026-12-13 |
| `docs/HA.md` | operator, auditor | Which state is shared vs per-process, what topology is proven, and what is not? | 2026-12-16 (WS-D) |
| `docs/KERNEL_AND_DRIVERS.md` | developer, operator | Why eBPF/ETW instead of a driver, and what are the sensor modes/limits? | 2026-12-13 |
| `docs/OIDC.md` | operator | How do I configure SSO, role mapping and break-glass? | 2026-11-20 |
| `docs/OPERATIONS.md` | operator | How do I install, back up, restore, upgrade, retain, monitor and handle 5.0 incidents? | 2026-12-16 (WS-D) |
| `docs/OS_COMPATIBILITY.md` | operator, auditor | Which OS versions/sensors/fallbacks are supported and what is live evidence? | 2026-11-23 |
| `docs/PACKAGING.md` | release engineer, operator | How do I build and install endpoint/server packages? | 2026-12-16 (WS-D) |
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
| `docs/THREAT_MODEL.md` | auditor, developer | What are the assets, trust boundaries and mitigations? | 2026-11-21 |
| `docs/YARA_FEEDS.md` | operator | How do signed YARA feeds, key rotation and fail-closed import work? | 2026-11-20 |
| `docs/youtrack_tickets.csv` | developer, auditor | Which YouTrack tickets were tracked for the 4.x work? | 2026-11-20 |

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
| `docs/diagrams/README.md` | developer, auditor | Which diagrams exist, what question does each answer, what is deliberately not shown, and how are they exported? | 2026-12-16 (WS-D) |
| `docs/diagrams/01-aegis-kraken.drawio` + `.svg` + `.png` | developer, auditor | Components of Aegis + Kraken and the single Kraken → Aegis channel | 2026-12-16 (WS-D, re-exported) |
| `docs/diagrams/02-kraken-standalone.drawio` + `.svg` + `.png` | developer, auditor | Kraken upload → static/detonated report without Aegis | 2026-12-16 (WS-D, re-exported) |
| `docs/diagrams/03-kraken-to-aegis.drawio` + `.svg` + `.png` | developer, auditor | Signed event delivery with Brain down | 2026-12-16 (WS-D, re-exported) |
| `docs/diagrams/04-command-queue.drawio` + `.svg` + `.png` | developer, auditor | Enqueue → ack and crash-before-ack redelivery | 2026-12-16 (WS-D, re-exported) |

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
| `docs/benchmarks/5.0/ui-audit.md` | auditor, developer | Which screens exist, what was rebuilt, and what are the measured UI numbers? | 2026-12-13 (WS-U PR #40 adds U2–U6 record) |
| `docs/benchmarks/5.0/network-policy.md` | auditor, operator | What is the network-policy design/provider evidence? | Open PR #37 (not on this branch) |
| `docs/benchmarks/5.0/kraken-lab.md` | auditor, operator | What is the Kraken lab evidence and multi-host design? | Open PR #39 (not on this branch) |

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
| `docs/PLAN_5.0/STATUS.md` | all | Which tasks are done/blocked and what is the exact check? | 2026-12-13 (WS-U PR #40 adds U2–U6) |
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

## 8. D3 — commands verified in this pass

Run on Windows 11 / Git Bash, repo root, 2026-12-16, on branch
`5.0/ws-d-docs` unless noted. Exit status is the actual command status.

| Command | Exit | Result / note |
|---|---|---|
| `bash scripts/ws_check.sh d` | 0 | `docs-links ok`; 1 ok, 0 failed, 0 skipped |
| `python scripts/generate_diagrams.py --render` | 0 | 4 `.drawio` written, 4 SVG + 4 PNG rendered with draw.io CLI |
| `python scripts/generate_diagrams.py --help` | 0 | usage printed |
| `python scripts/check_compose_limits.py` | 0 | `compose limits check PASS (env overrides + RDP overlay port)` |
| `python scripts/persistence_check.py` | 0 | `{"passed": true, "failures": []}` (static mode; live reboot not run) |
| `python scripts/signing_preflight.py --profile all` | 1 | expected: 4 operator secrets missing (`AEGIS_WINDOWS_PFX_BASE64`, `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID`) |
| `python scripts/soak_7d.py --help` | 0 | usage printed; formal soak not run |
| `python scripts/pilot_soak.py --help` | 0 | usage printed; live soak not run |
| `python scripts/demo.py --help` | 0 | usage printed; tag-only tour not run |
| `python scripts/api_smoke.py --help` | 0 | usage printed; live smoke not run in this pass |
| `python scripts/detection_quality_corpus.py --help` | 0 | usage printed; no labelled corpus supplied |
| `python scripts/ap126_evidence.py --help` | 0 | usage printed; no authorized sample/lab supplied |
| `node frontend/scripts/check-contrast.mjs` | 0 | run on WS-U branch `5.0/ws-u-frontend` (PR #40): PASS 38 pairs WCAG AA |

Commands in docs that were **not** run here and why: `docker compose up` /
`install.sh` / `install.ps1` (would start or rebuild the lab stack and need
secrets), `docker compose ... --scale` HA drill (needs a fresh HA overlay and
is guarded), `scripts/dr_drill.sh` / `restore-db.sh` / `purge-retention.sh`
(destructive/needs real backups), live `curl` calls with credentials, Windows
PowerShell/MDM scripts (need a managed tenant/host), real signing with operator
keys, AP-126/AP-127 with real sample/corpus, live device policy apply and
packet capture (no enrolled/elevated device), multi-host failover (no managed
PostgreSQL/Redis), and `python scripts/generate_diagrams.py --render` on a
machine without draw.io (this host has `/c/Program Files/draw.io/draw.io.exe`).
A command that has never been run is a guess with a code fence; the list above
is the verified subset, not a claim that every fence in every document was
executed.

## 9. D5 — diagram inventory and re-export status

| Diagram | Question | Source | Embedded in | Re-export |
|---|---|---|---|---|
| 01 Aegis + Kraken | Which components exist and which single channel connects Kraken to Aegis? | `docs/diagrams/01-aegis-kraken.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-16 |
| 02 Kraken standalone | How does a sample reach a static/detonated report without Aegis? | `docs/diagrams/02-kraken-standalone.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-16 |
| 03 Kraken → Aegis | How does a signed event reach Aegis when the Brain is down? | `docs/diagrams/03-kraken-to-aegis.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-16 |
| 04 Command queue | What happens between enqueue and ack, including crash before ack? | `docs/diagrams/04-command-queue.drawio` | `docs/ARCHITECTURE.md`, `docs/diagrams/README.md` | 2026-12-16 |

No current document embeds a `.png`; the PNGs remain as 2× raster fallbacks
with the reason stated in `docs/diagrams/README.md`. No diagram contains a
measured number. **Open obligation:** WS-L (agent topology), WS-S (sensor
flow), WS-R (flow capture/device applier), WS-N (policy path) and WS-K (lab)
must trigger another `python scripts/generate_diagrams.py --render` after
their merges; the generator still emits a legacy edge for the removed Link
node in diagram 01, to be cleaned up with WS-L.

## 10. D7 — release notes draft

`docs/RELEASE_NOTES_5.0.0_DRAFT.md` is the draft `5.0.0` note with the 4.3
structure (what is proven, what is not, what needs operator input) plus the
not-allowed claims list. It is based on `CHANGELOG.md` `[Unreleased]` and the
open 5.0 PRs; the gatekeeper approves the final wording and writes
`CHANGELOG.md`. `CHANGELOG.md` was not modified by WS-D.

## 11. Known gaps (named)

- `docs/benchmarks/5.0/network-policy.md` and `kraken-lab.md` are on open PRs
  #37/#39, not on this branch; links to them are plain code paths until merge.
- Diagram 01 generator still has a legacy `link` edge after the node removal;
  re-export after WS-L merge.
- Live device policy apply, live packet capture, multi-host failover, real
  signing, MDM tenant, AP-126/AP-127 and the formal seven-day soak remain
  operator inputs or open gates, not documentation defects.
- `docs/PLAN_5.0/**` is outside WS-D ownership and was not edited.
