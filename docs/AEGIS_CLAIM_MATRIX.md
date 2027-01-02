# Aegis 5.0 — matrice claim, implementazione, test ed evidenza (Fase 0, aggiornata 2026-12-31)

Data: 2026-12-31. Worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-brain-detection`.
Branch: `5.0/par-brain-detection`. Base storica della matrice:
`8335f46a59dd017a66fd324a066e82a8a5bac5ab`. Le sessioni 08-09 hanno aggiunto
commit locali di codice, test e docs (sessione 08: `25c20a0`, `1051dd5`,
`d6e51e9`, `4e814ce`; sessione 09: `dc32475` per il test E2E e il commit docs
successivo). Il 2026-12-31 sono stati aggiunti il workbench SOC (`78f1b5d`,
docs `0eb9146`) e il builder del corpus operativo (`750fd09`), sempre senza
push, merge, tag o deploy. Il branch `dev` di integrazione e il worktree live
non sono stati modificati.

Ambito: solo Aegis (Brain, frontend, agent, packaging, CI). Kraken ha la sua
matrice in `docs/KRAKEN_CLAIM_MATRIX.md`. Questa matrice non certifica la GA:
collega ogni claim del piano operativo Aegis 5.0 a codice, consumer/UI, test,
evidenza raw, limite e stato, e serve da gate seriale di Fase 0 di
`docs/AEGIS_5.0_ACTION_PLAN.md` §4.

Stati usati:

- `verified`: prova locale o CI referenziata eseguita sul commit indicato e
  coerente con l'ambito dichiarato.
- `partial`: implementazione e test presenti, ma il requisito GA non è chiuso
  o la prova copre solo una parte (lab, mock, dev server, un solo OS).
- `not proven`: solo documentazione o test simulato senza prova del requisito.
- `blocked`: serve un input o una risorsa esterna non disponibile (host,
  credenziali, corpus, cluster, tempo reale).

Le date e i commit delle evidenze precedenti restano quelli registrati in
`docs/PLAN_5.0/STATUS.md`; questa matrice riassume lo stato al 2026-12-30 e
non sostituisce i raw.

## 0. Baseline e input gratuiti disponibili

| Voce | Stato al 2026-12-30 | Evidenza / limite |
|---|---|---|
| Worktree e branch | `5.0/par-brain-detection`, base `8335f46`; commit locali su branch, nessun push/tag/merge | `git status`, `git log`; worktree allineato al commit corrente |
| Integrazione remota | `blocked`: CI remota e PR non eseguite in questa passata | `docs/RELEASE_CHECKLIST_5.0.md` §6; coordinatore/I9 |
| Ambiente locale | Windows 11, Git Bash, Docker Desktop, WSL2, Python venv `../aegis-ecosystem/.venv315`, Node/npm, Chromium Playwright | test disposable locali; nessun host elevato dedicato |
| DB/Redis di test | PostgreSQL 16 + Redis 7 in container disposable, rimossi a fine prova | raw e cleanup in `docs/PLAN_5.0/STATUS.md` |
| Corpus operativo etichettato | corpus finale redatto e versionato in `docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z` (75.305 campioni: 75.302 benigni, 3 malicious; `capture_complete=true`; manifest con SHA-256 file/corpus, hash raw, provenance e contatori redazione); raw locale `.tmp` non committato | `scripts/build_operational_corpus.py`; manifest e README del corpus; `docs/PLAN_5.0/STATUS.md` sessione 16; gate `ap127_evidence.py --enforce` exit 0 con `raw/detection-quality-operational-24h-20261231.json` |
| Credenziali provider OSINT/Telegram/OIDC | non disponibili | nessun acquisto; test solo mock/offline |
| Host/device esterni | assenti: Windows elevato, Linux reale, OpenWrt, cluster K8s/HA, VM CAPE/KVM | gate `blocked`/`not proven` |
| Canale di distribuzione senza spesa | decisione zero-spend registrata; Windows trusted non assunto | `docs/RELEASE_CHECKLIST_5.0.md` §0; verifica percorso ancora aperta |

## 1. Matrice claim → implementazione → consumer/UI → test → evidenza → limite → stato

| Claim | Implementazione / path | Consumer / UI | Test / evidenza | Raw / riferimenti | Limite | Stato |
|---|---|---|---|---|---|---|
| Regole detection endpoint (euristiche, Sigma, correlazioni, flow) e spiegazione alert | `aegis-brain/app/rules/`, `app/services/detection_context.py`, `alert_explanation.py`, `telemetry_service.py` | API `/telemetry/alerts`, `/detections/coverage`; UI Triage e alert detail | unit test mirati e suite Brain completa; `docs/benchmarks/5.0/detection-baseline.md`, `detection-rules-matrix.md` | `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session04-followup.txt`; test `test_detection_context.py`, `test_alert_explanation.py`, `test_heuristic_engine.py` | corpus solo lab; niente claim produttivo precision/recall; sensori degraded/eventi persi restano espliciti | `partial` |
| Gate qualità detection e anti-falso-positivo (AUD-29-13) | `scripts/detection_quality_corpus.py`, `scripts/ap127_evidence.py`, `scripts/build_operational_corpus.py`, fixture lab in `tests/fixtures` / corpus versionato | report lab, gate CLI e corpus operativo locale 24h; badge API/UI `lab-only`/`BLOCKED` non aggiornati in questa passata | sei split 2026-12-30 con `--enforce --min-recall 0.95 --max-fpr 0.05`, tutti exit 0; lab-v2 2026-12-30 (session09): tutti e 3 gli split `--enforce` exit 0, 362 campioni each, TP120/FP0/FN0/TN242, precision/recall 1.0, 65/65 scenari; targeted detection/Sigma/FP 215 passed; build parziale operativo 2026-12-31 con `ap127_evidence.py --enforce` exit 0 dopo hardening S007/S009/S012 v1.1 (TP3/FN0/FP105/TN19492, recall 1.0, FPR 0.54%, 3/3 scenari; 236 test detection, lab-v2 3/3 exit 0); **corpus operativo finale 24h 2026-12-31** (`docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z`, SHA `ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74`, `capture_complete=true`) con `ap127_evidence.py --enforce` exit 0: TP3/FN0/FP1086/TN74216, recall 1.0, FPR 1.44%, precision 0.0028, F1 0.0055, MCC 0.0521, 3/3 scenari | `raw/detection-quality-{lab-,}{training,validation,regression}-2026-12-30.json`; `raw/detection-quality-lab-{training,validation,regression}-ga-2026-12-30.json`; `raw/detection-quality-targeted-ga-2026-12-30.txt`; `raw/detection-quality-operational-partial-20261231-{before,after}-rule-hardening.json`; `raw/detection-quality-operational-24h-20261231.json`; `docs/benchmarks/5.0/detection-baseline.md`, `brain-detection-session09.md` | lab-v2 sintetico; corpus operativo locale su singolo laptop con 3 soli processi simulati e 1 scenario benigno; 1.086 FP residui su benigni (S004 1.057, S009 675, S012 28, S007 3 righe fired) e prevalenza non rappresentativa; replay offline senza gate dev-workload; badge API/UI non aggiornati; nessun claim di prevalenza/precision produttiva generale | `verified` (gate locale 24h con provenance/checksum e lab) / `partial` (precision/prevalenza produttiva, badge API/UI) |
| UEBA e anomaly engine | `app/rules/ueba.py`, `app/services/anomaly_engine.py`, exporter/evaluator | alert UEBA, API e Triage; badge/contesto | test UEBA/anomaly; benchmark costo in-process e integrato | `docs/benchmarks/5.0/ueba.md`; `raw/brain-anomaly-*.json` | baseline e soglie solo lab; nessun soak/capacità; corpus reale assente | `partial` |
| SentinelX: verdetto, provenance, estrazione multi-campo e fallback degradato | `app/services/sentinelx.py`, `alert_enrichment.py`, `app/api/v1/sentinelx.py`, `frontend/src/components/pages/SentinelX.tsx`, `frontend/src/services/api.ts`; dedupe proposte per azione e proof preservation | `/sentinelx/rules`, agenda verdict/proposals, contesto alert; UI SentinelX con badge `LAB-ONLY`/`BLOCKED`/`DEGRADED` | test mock/offline e UI E2E contratti SentinelX/OSINT | test `test_sentinelx.py`, `test_sentinelx_osint_provenance.py`, `test_sentinelx_provider_health.py`; `docs/SENTINELX_OSINT.md` §10; `raw/brain-full-suite-2026-12-30-session05-backend-hardening.txt` | provider reali non testati; i dati mancanti non diventano `clean` | `partial` |
| Provider OSINT reali (VirusTotal, AbuseIPDB, Shodan) | client e configurazione in `app/services/sentinelx.py` | badge provider health e note UI | solo mock/offline; nessuna chiamata live con credenziali | `docs/SENTINELX_OSINT.md`; `test_sentinelx_provider_health.py` | credenziali, quote e qualità dati live non disponibili | `blocked` |
| Regole/proposte SentinelX e approvazione | `app/services/sentinelx_rule_proposals.py` (cluster recenti, supporto>=3, breadth>=2 host o >=2 giorni, condizioni multiple non volatili, controlli negativi baseline+FP storici, dedupe `CustomRule`), API `/sentinelx/rule-proposals` e audit; approvazione crea `CustomRule` inattiva di default | UI proposals `proposed` / approvazione admin; API GET/scan/approve | test `test_sentinelx_rule_proposals.py` e suite Brain; E2E `brain-contracts.spec.ts` | `docs/benchmarks/5.0/brain-detection-session08.md`; `raw/brain-full-suite-2026-12-30-session09-ga.txt`; test `test_sentinelx.py` | validazione su alert sintetici e controlli benefici locali; soglie non calibrate su telemetria operativa; nessuna auto-applicazione | `partial` |
| Disposizione triage e audit (TP/FP/inconclusive) senza suppressione globale | endpoint disposition e audit in `app/api/v1/telemetry.py`, modelli/servizi | pannello `alert-triage-disposition` in Triage | E2E `alert-case-remediation.spec.ts`, `brain-contracts.spec.ts` | raw E2E 2026-12-30 in `raw/e2e-playwright-2026-12-30-*.txt` | E2E su dev server; live browser/UI manuale non eseguito | `verified` (locale) |
| Resolve veritiero e verifica remediation | stato alert/remediation, P3 `brain-resolve-truth.md`, servizi API | alert detail: verified/attested/resolution basis; resolve solo con evidenza | test Brain e E2E `brain-contracts.spec.ts` (ACK, attestazione, 409); `tests/integration/test_containment_remediation_e2e.py` (PostgreSQL/Redis reali: approvazione -> coda -> poll -> ACK `ack_ok` -> 409 -> attestazione -> resolve; coda piena -> `failed` e 409), 2 passed | `docs/benchmarks/5.0/brain-resolve-truth.md`; `docs/benchmarks/5.0/brain-detection-session09.md`; `raw/brain-full-suite-2026-12-30-session09-ga.txt`; raw E2E 2026-12-30 | apply/rollback reale su device Windows/Linux e stato incident/policy live non provati; nessun comando eseguito su agente reale | `partial` |
| Protezione processi di sistema e contenimento malware approval-gated | `app/services/system_processes.py`, `alert_resolution.py`, `playbook_engine.py`, `redis_consumer.py`, `telemetry_service.py`, `heuristic_engine.py`, `app/api/v1/telemetry.py`: classificazione fail-open, blocco azioni distruttive, endpoint `containment-request` con `confirm=true` | API resolution-plan/containment-request/approval; UI pannello contenimento (compilata, non verificata visivamente in questa passata) | test `test_system_process_protection.py`, `test_alert_containment.py`, `tests/integration/test_containment_remediation_e2e.py`; suite Brain completa | `docs/benchmarks/5.0/brain-detection-session08.md`, `brain-detection-session09.md`; `raw/brain-full-suite-2026-12-30-session09-ga.txt` | nessun agente o dispositivo reale esegue stop/quarantena; enforcement endpoint, firewall/DNS live e host elevati non provati | `partial` |
| Telegram come notifica | `app/services/telegram_notifier.py`, pubblicazione post-commit in `alert_enrichment.py`, UI settings | notifica alert; UI settings admin/viewer | test unit/redaction e E2E `telegram-settings.spec.ts` (failure/viewer) | test notifier; raw E2E 2026-12-30 | token/chat reali assenti; consegna live e rate limit provider non provati | `partial` |
| Brain API, auth, RBAC, rate limit e sessione | FastAPI app, router v1, middleware sicurezza/rate limit | UI login/sessione, ruoli admin/analyst/viewer | suite Brain completa; E2E `session.spec.ts`, `users.spec.ts`, `ui-states.spec.ts`, `brain-contracts.spec.ts` | `raw/brain-full-suite-2026-12-30-session04-followup.txt`; raw E2E 2026-12-30 | OIDC reale assente; test su DB/Redis disposable | `verified` (locale) |
| Frontend SOC: viste, stati, keyboard, grafici/timeline, mobile | `frontend/src/**`, React/Vite, test Playwright | console SOC completa | build `tsc -b && vite build` exit 0 (2026-12-30); suite E2E Playwright completa su backend reale **69 passed, 9 skipped, 0 failed** (2027-01-02), inclusi `soc-workbench.spec.ts` e `live-kraken-pages`; immagine frontend ricostruita | raw E2E 2026-12-30 e verifica 2027-01-02; `frontend/e2e/soc-workbench.spec.ts` | nessuna verifica visiva manuale né screen reader reale; 9 skip condizionali/env legittimi (nessuno skip mascherato); bundle e2e non standalone | `partial` |
| Sensori agente Windows/Linux: enrollment, heartbeat, ETW/eBPF, fallback | `aegis-agent/**`, schemi evento C2/C5 congelati, helper kernel | DB/API/telemetria; Fleet UI | test Go e evidenze lab documentate | `docs/benchmarks/5.0/s2-windows-etw-burst.md`, `sensor-inventory.md`, `router.md`; `docs/PLAN_5.0/STATUS.md` | host Windows elevato e Linux privilegiato reali non disponibili; fallback/privilegi dichiarati | `partial` |
| Aggiornamento remoto agente firmato con rollback | `aegis-agent/internal/update/**`, `app/services/deploy.py`, helper Windows | agenti e API deploy | Go test e test Linux container; Brain `test_deploy_security.py` | `docs/UPDATE_SECURITY.md`; `docs/PLAN_5.0/STATUS.md` 2026-12-28 | sostituzione servizio Windows elevato e reboot/systemd reale `not proven` | `partial` |
| Flow visibility, collector NetFlow e packet capture | `aegis-agent/internal/flow/**`, `netflow_collector.py`, capture API/UI | eventi `NETWORK_FLOW`, `/flows`, capture UI | test Go/Brain e prova WSL2 non privilegiata documentata | `docs/benchmarks/5.0/flow-capture.md`, `network-policy.md`; ledger WS-R | 500 flow attraverso NAT su host privilegiato e capture live su agente reale non eseguiti | `partial` |
| Policy firewall/DNS e device applier | servizi policy Brain, approvazione, TTL/rollback; fail-closed ASN/hash/rollback aggregato; `aegis-agent/internal/policyapply/**` | UI firewall/DNS, proposte e audit | test unit/API e regressioni multi-device; E2E policy UI | `docs/benchmarks/5.0/network-policy.md`; `raw/brain-full-suite-2026-12-30-session05-backend-hardening.txt`; raw E2E 2026-12-30 | apply/rollback/hash/reboot su device disposable Windows/Linux non eseguiti | `partial` |
| Honeytoken / `DECOY_ACCESS` | `aegis-agent/internal/guard/honeytoken/**`, Brain honeytoken API/servizi | incidenti/alert honeytoken, proposte governate | test Go/Brain e prova lab WSL2 registrata nel ledger | `docs/PLAN_5.0/STATUS.md` blocchi WS-H; `docs/PLAN_5.0/CONTRACTS.md` C2 | solo lab Aegis; produzione e deployment multi-host non provati | `partial` |
| SIEM/syslog ingest e API log/search | parser/scrittura syslog, router log/search, retention | UI SIEM/log/search | test Brain e query API; fixture/replay nei test | `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md`; `brain-phase3-remediation-contracts-siem.md` | listener UDP/syslog e fonti reali promesse non esaustivamente provati; limiti nel doc | `partial` |
| SOC workbench L2: investigazione alert, pivot entità, query salvate, hunting, salute fonti e slice SIEM priorità 2 | `app/services/soc_{entities,saved_queries,investigation,hunting,ingest_health,correlation_rules,detection_lifecycle,scheduled_hunts}.py`, `app/api/v1/soc_workbench.py`, modelli `Soc*`, migrazioni additive `0035`–`0039`; UI `SocWorkbench.tsx`, `SocIngestHealthPanel.tsx` | API `/api/v1/soc/...`: investigazione, entità, query salvate, hunting, correlazione, lifecycle/backtest, schedule e ingest-health/SLO/history; UI SOC Workbench (correlation, scheduled hunts, proposals) e pannello ingest health/SLO/history in Log Sources; alert dedup separato da prevalenza | 6 file integrazione SOC **26 passed** su PostgreSQL/Redis disposable; migrazioni 0035→0039 create 7 tabelle, downgrade a 0035 rimosse (0), re-upgrade 7; `ruff` pulito; E2E reale `soc-workbench.spec.ts` **3 passed** nella suite Playwright completa **69 passed, 9 skipped, 0 failed** (2027-01-02); suite Brain completa **1519 passed, 5 skipped** | `docs/SOC_INVESTIGATION_HUNTING.md`; `docs/SIEM_CAPABILITY_GAPS.md`; `docs/API_CONTRACTS_5.0.md` §4.2; `docs/PLAN_5.0/STATUS.md` sessione 15 e integrazione 2027-01-02; commit `022a6b2`, `9f3b7c7`, `badc2d6`, `9693097` | nessun daemon scheduler/worker né cattura automatica snapshot; `events_dropped` = righe invalide rifiutate; nessuna azione automatica su firewall/DNS/alert/regole; lifecycle non attiva `CustomRule`; nessun corpus operativo finale; nessuna verifica manuale screen reader | `verified` (backend + UI E2E locale) / `partial` (scheduler demo assente) |
| Backup, restore, retention e operazioni | script/runbook, retention scheduler, test/check statici | API/audit/operator runbook | test locali e check statici | `docs/OPERATIONS.md`, `docs/HA.md`, `docs/PERSISTENCE.md`; raw ledger | restore reale, failover e disaster recovery su host indipendenti non eseguiti | `partial` |
| Packaging, firma zero-spend e installazione pulita | `.github/workflows/**`, `packaging/**`, `scripts/verify_release_signatures.py`, `release-smoke.py` | artefatti MSI/deb/RPM/ipk/offline bundle | job e test locali documentati; nessuna release pubblicata | `docs/PACKAGING.md`, `docs/RELEASES.md`, `docs/RELEASE_SIGNING.md`, `docs/UPDATE_SECURITY.md` | MSI elevato, deb/RPM reali, upgrade 4.3→5.0, uninstall `ProgramData` e clean-host non eseguiti | `blocked` / `not proven` |
| Compose single-node, Helm/K8s e HA | `deploy/**`, overlay Compose, chart Helm | stack operator e UI; smoke Compose | check statici Compose; stack disposable usati per test | `docs/HA.md`, `docs/KUBERNETES_HA.md`, `scripts/check_compose_*.py` | install/upgrade/rollback Helm runtime, multi-node e failover con PostgreSQL/Redis gestiti non eseguiti | `partial` / `blocked` |
| Sicurezza, segreti e supply chain | security middleware, secret handling, workflow scan, review docs | API/UI e pipeline CI | scan/test locali documentati; review da ripetere sul commit congelato | `docs/SECURITY_REVIEW_5.0.md`, `docs/THREAT_MODEL.md`, `docs/RELEASE_CHECKLIST_5.0.md` §6 | CI remota, SBOM/firma sul candidato e review finale non chiuse | `partial` |
| Soak 7 giorni e misure CPU/scale | `scripts/soak_7d.py`, benchmark e monitoraggio | report operativo/GA | tentativi precedenti non conclusi; nessun soak formale corrente | `docs/benchmarks/5.0/soak-7d.md`; `docs/PLAN_5.0/STATUS.md` | host dedicato/RC images e 7 giorni reali senza buchi mancanti; R6 CPU, G8/G10/G11/G12 aperti | `blocked` |
| AI Chat e Time Machine | servizi AI/contesto e API; UI chat/timeline | UI AI Chat, Time Machine | test Brain e E2E `time-machine.spec.ts` | `docs/AI.md`; raw E2E 2026-12-30 | provider AI live e tenant esterni non provati; riepiloghi non autorevoli per contratto | `partial` |

## 2. Conflitti e ambiguità riconciliati in Fase 0

| Tema | Decisione/stato al 2026-12-30 | Evidenza e limite residuo |
|---|---|---|
| `DECOY_ACCESS` riservato vs uso WS-H | Il contratto C2 lo dichiara riservato e WS-H lo implementa in Wave 2; gli eventi lab sono prodotti dal collector honeytoken, non da un collector generico | `docs/PLAN_5.0/CONTRACTS.md` C2; ledger WS-H; resta lab-only, nessun claim produttivo |
| `NETWORK_FLOW` congelato vs producer | Schema C2/C5 congelato; il producer WS-R e il collector NetFlow esistono e hanno test; nessuna modifica di schema in questa passata | `docs/PLAN_5.0/CONTRACTS.md`; `docs/benchmarks/5.0/flow-capture.md`; prova privilegiata 500 flow assente |
| Mismatch incident/policy dopo rollback e resolve | Resolve è stato triage; remediation richiede `resolution_satisfied` (verified o attestato) e la UI mostra il motivo del 409 | `docs/benchmarks/5.0/brain-resolve-truth.md`; E2E `brain-contracts.spec.ts`; rollback reale su device ancora aperto |
| API resolve vs remediation reale | La API non dimostra il successo remediation: `resolve` non equivale a apply/rollback verificato; il device applier resta gate live | test E2E/locali; host Windows/Linux disposable mancanti |
| Policy di rimozione dati/identità e `C:\ProgramData\Aegis` su uninstall | Non dichiarata come verificata; resta gate packaging/lifecycle | `docs/RELEASE_CHECKLIST_5.0.md` §2 e §5; input: host elevato e policy operatore |
| Firma free-only vs istruzioni production signing | Decisione zero-spend; ogni artefatto conserva il proprio `mode`; il percorso production GPG è opzionale e richiede input gratuiti | `docs/RELEASE_CHECKLIST_5.0.md` §0; nessun artefatto pubblicato o verificato sul tag |
| Support matrix build vs runtime | Compilato/CI-tested/runtime-tested/supportato restano distinti; nessuna promessa di parity per OS o sensore non eseguito | matrice packaging e `docs/OS_COMPATIBILITY.md`; gate Fase 6 ancora aperto |

## 3. Blocker atomici Aegis

Ogni blocker ha un input preciso; nessun workaround altera il claim.

| ID | Blocker / input necessario | Owner corsia | Impatta | Prossima azione senza spesa |
|---|---|---|---|---|
| B1 | CI remota sul commit candidato e verde richiesto (branch/PR e accesso remoto) | I0/I9 | release, gate finali | preparare PR/branch quando autorizzato; nessun push ora |
| B2 | Soak formale 7 giorni su host dedicato con RC e monitoraggio buchi | I10/I9 | GA finale, R6/G8/G10–G12 | prenotare host/immagini; non comprimere il tempo |
| B3 | Corpus operativo autorizzato, redatto, etichettato con provenance e SHA-256: **fornito 2026-12-31** (corpus locale 24h in `docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z`, gate `ap127_evidence.py --enforce` exit 0); restano limiti di rappresentatività (singolo laptop, 3 righe malicious simulate, 1 scenario benigno) | I3 | claim detection produttivo, AUD-29-13 | usare il corpus locale come evidenza operativa limitata; per claim generali raccogliere corpus multi-host/pilot etichettato e aggiornare badge API/UI |
| B4 | Credenziali/quote provider OSINT (VirusTotal, AbuseIPDB, Shodan) | I3 | live OSINT, verdetto multi-fonte | restare su mock/offline e badge `BLOCKED` |
| B5 | Bot Telegram reale, chat allowlist e test delivery/outage | I8 | notifica live | test settings/redaction già coperti; live resta `blocked` |
| B6 | IdP OIDC reale e realm di test | I4/I7 | SSO live | test mock/disposable; live resta `blocked` |
| B7 | Host Windows elevato e Linux reale/systemd disposable | I1/I2/I6 | sensori, updater Windows, apply/rollback, capture | eseguire solo su host dedicati autorizzati |
| B8 | Device OpenWrt reali per architetture dichiarate | I1/I6 | support matrix router | marcare `not executed` per architettura |
| B9 | Cluster K8s/Helm multi-node e secondo host/PostgreSQL+Redis gestiti per HA | I9/I10 | HA, failover, RTO/RPO | mantenere distinzione da prova WSL2 same-kernel |
| B10 | VM/KVM o host per CAPE/detonazione | I6/owner Kraken | detonazione | nessun claim CAPE finché non eseguito |
| B11 | Screen reader reale e verifica manuale/reflow sulle viste SOC prioritarie | I7 | accessibilità UI | test semantici E2E presenti; verifica umana mancante |
| B12 | Artefatti pubblicati 4.3, host elevati, MSI/deb/RPM, upgrade/rollback/uninstall puliti | I9 | packaging e lifecycle | non fabbricare un 4.3 locale; registrare `not executed` |
| B13 | Misure R6 CPU/scale e soak su hardware rappresentativo | I10 | capacità e performance | pubblicare solo misure con raw e metodologia |
| B14 | Canale Windows trusted a costo zero e relativa documentazione di trust | I9/I0 | distribuzione Windows | verificare solo se eligibilità reale; altrimenti avvisi espliciti |
| B15 | Suono nativo nel client | prodotto/UI | notifica sonora | non supportato dal client; nessun workaround simulato |

## 4. Owner per corsia e contratti/path riservati

Riferimento: `docs/AEGIS_5.0_ACTION_PLAN.md` §5 e
`docs/PLAN_5.0/CONTRACTS.md` (C1–C11). In questa passata nessun path di altre
corsie è stato modificato: solo `frontend/e2e/**`, `docs/**` e i raw E2E.

| Corsia | Owner/path primari | Interfaccia riservata |
|---|---|---|
| I0 Re-baseline | coordinatore; piano, registry, docs di piano | questa matrice; nessuna implementazione di altre corsie |
| I1 Sensor health | WS-S `aegis-agent/internal/{telemetry,kernel,networkscan,event}/`, `aegis-ebpf/` | C2/C5 congelati |
| I2 Agent reliability | WS-G `aegis-agent/**` secondo C9 | updater/secret/lifecycle |
| I3 Detection/SentinelX | WS-DT `aegis-brain/app/rules/**` e servizi detection; SentinelX su file assegnati | C1/C3, corpus e provenance |
| I4 SIEM/Brain ingest e case API | WS-A `aegis-brain/**` fuori carveout C9 | API additive, migrazioni serializzate |
| I5 Policy/remediation Brain | WS-N `app/services/policy/**`, API/modelli assegnati | C11, approvazione/audit/rollback |
| I6 Flow producer/applier | WS-R `aegis-agent/internal/{flow,capture,policyapply}/` | C2/C11, endpoint disposable |
| I6b Deception/honeytokens | WS-H guard/honeytoken + servizi/API Brain | C2, remediation governata, solo Aegis |
| I7 UI SOC | WS-U `frontend/**`; test E2E con path assegnati | contratti API congelati; nessun backend |
| I8 Telegram | Brain notification service/test e UI settings/E2E | C1/C8, RBAC, solo notifica |
| I9 Packaging/CI | WS-P `.github/workflows/**`, `packaging/**`, `deploy/**` | input operatore, nessun segreto in fork |
| I10 Evidence/release | WS-Q `docs/benchmarks/5.0/**` e script evidence | raw riproducibili, review separata |
| I11 Docs/operations | WS-D `docs/**` esclusi piano/benchmark, runbook | claim onesti e allineati al codice |

## 5. Evidenza della passata 2026-12-30 (Detection/Brain)

- Sessione 08 2026-12-30 (commit `25c20a0`, `1051dd5`, `d6e51e9`, `4e814ce`):
  protezione processi di sistema verificati, contenimento malware
  approval-gated, proposte regole SentinelX validate; 18 test nuovi e suite
  Brain **1434 passed, 9 skipped**; dettaglio in
  `docs/benchmarks/5.0/brain-detection-session08.md`.
- Sessione 09 2026-12-30 (commit `dc32475` + commit docs): containment
  end-to-end su PostgreSQL 16/Redis 7 reali (`test_containment_remediation_e2e.py`,
  2 passed), qualità lab-v2 su 3 split `--enforce` (TP120/FP0/FN0/TN242,
  65/65 scenari), targeted detection/Sigma/FP 215 passed, suite Brain completa
  **1436 passed, 9 skipped**; raw
  `raw/brain-full-suite-2026-12-30-session09-ga.txt`,
  `raw/detection-quality-lab-{training,validation,regression}-ga-2026-12-30.json`,
  `raw/detection-quality-targeted-ga-2026-12-30.txt`; dettaglio in
  `docs/benchmarks/5.0/brain-detection-session09.md`.
- Hardening backend logico 2026-12-30 (nessuna modifica UI, schema o migrazioni):
  policy fail-closed su ASN non risolvibile/empty-match, hash C11 con OS
  sconosciuto, rollback multi-device aggregato, retry expiry dei soli device
  falliti, apply parziale; SentinelX preserva i proof details su osservazioni
  parziali e deduplica le proposte sinkhole per azione; YARA redige i token
  query negli errori fetch. Test mirati e suite Brain completa:
  **1374 passed, 8 skipped**, exit 0; raw
  `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session05-backend-hardening.txt`.
  Gli 8 skip restano 4 YARA (`yara-python` assente) e 4 dnsmasq; non contano
  come pass. Contratto aggiornato in `docs/benchmarks/5.0/network-policy.md`.
- Suite Brain completa su PostgreSQL 16/Redis 7 disposable:
  **1365 passed, 8 skipped**, exit 0; raw
  `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session04-followup.txt`.
  Gli 8 skip sono 4 test YARA (`yara-python` assente nel venv host) e 4
  dnsmasq; non sono conteggiati come pass.
- Gate qualità detection: sei split `--enforce` exit 0, solo fixture lab
  (`production_claim=false`); raw
  `docs/benchmarks/5.0/raw/detection-quality-{lab-,}{training,validation,regression}-2026-12-30.json`.
- Statici: `ruff check app tests --select E9,F63,F7,F82` passed,
  `python -m compileall -q app tests` exit 0, `git diff --check` exit 0.
- Frontend: `npm run build` (`tsc -b && vite build`) exit 0; nessuna verifica
  visiva browser.
- E2E Playwright disposable del 2026-12-30: stack host con PostgreSQL 16 e
  Redis 7 disposable, Brain `uvicorn` su `127.0.0.1:18081`, Vite dev con
  proxy su `127.0.0.1:15173`. La prima run ha esposto una expectation test
  obsoleta sulla nota SentinelX e una race di refresh lista alert nei test;
  corretti solo gli spec E2E (`frontend/e2e/ui-states.spec.ts`,
  `alert-case-remediation.spec.ts`, `brain-contracts.spec.ts`) e riverificati.
  Raw: `docs/benchmarks/5.0/raw/e2e-playwright-2026-12-30-session04-run1.txt`
  (73 passed, 13 skipped, 4 failed), `...-targeted.txt` (12 passed, 1
  skipped) e `...-final.txt` (**77 passed, 13 skipped, 0 failed**, exit 0,
  3.0m). Gli skip sono test live/opzionali non abilitati (Kraken live, OIDC
  provider reale e spec opt-in); non contano come pass. Dettaglio in
  `docs/PLAN_5.0/STATUS.md`.
- Limiti E2E: Vite dev server, non bundle buildato; nessun Kraken live, OIDC
  provider reale, Telegram reale né host esterni; gli skip sono riportati nel
  raw e non contano come pass.

GA non raggiunta: restano aperti/blocked i gate di
`docs/RELEASE_CHECKLIST_5.0.md` §6 e i blocker B1–B15 di questa matrice.
