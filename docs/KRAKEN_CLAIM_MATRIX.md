# Kraken 5.0 — matrice claim, implementazione, test ed evidenza (K0, aggiornata 2026-12-25)

Data: 2026-12-25. Branch: `feat/kraken`, commit base `532eda3`; commit codice
verificati in questo passaggio: `4b9ecc9` (S3/MinIO reale), `871acab` (UI
errori/accessibilità), `f5af8e6` (import Python 3.11), `4a82b62` (RDP live),
`d001a67` (chiavi effimere nel probe RDP), oltre ai commit `0722423`–`4516fd2`
già verificati (più il commit documentale finale). Ambito: solo prodotto Kraken. La matrice non certifica la GA:
collega ogni claim del piano operativo Kraken 5.0 a codice, test, evidenza,
limite e stato. Stati: `verified` (prova locale eseguita sul commit),
`partial` (implementazione/test presenti, requisito GA non chiuso),
`not proven` (solo doc o test simulato), `blocked` (serve risorsa esterna o
host non disponibile).

## 1. Baseline misurata (2026-12-25, Windows 11, Git Bash)

Interprete: `.venv315/Scripts/python.exe` (Python 3.15.2, pytest 9.2.0),
eseguito in `services/kraken` del worktree dedicato `../aegis-wt-kraken`,
senza toccare lo stack attivo `aegis-w3`/`aegis-gate`.

| Comando | Exit | Esito |
|---|---|---|
| `python -m pytest tests/unit -q --no-cov` | 0 | 261 passed, 2 skipped (44,38 s); `test_source_ip_linux.py` skippato su Windows (Linux-only) |
| `python -m pytest tests/integration -q --no-cov` | 0 | 55 passed (15,94 s) |
| import `app.main` con Python 3.11.18 in container + worktree montato | 0 | `PY311_IMPORT_OK`; corretto `NameError` su `Optional` in `metrics.py` (era mascherato da Python 3.15) |
| `python scripts/k2_real_integration.py` | 0 | Postgres 16 + Redis 7 reali in Docker isolato; migrazioni 0001→0009→0008→0009; retention K2; blacklist/refresh/SSO Redis; cleanup verificato |
| `python scripts/k2_s3_real_integration.py` | 0 | MinIO reale isolato: upload/analisi/delete/retention S3 verificati; failure isolation con MinIO fermo; cleanup verificato |
| `python scripts/k3_rdp_live_probe.py` | 0 | xrdp ricostruito da `rdp/Dockerfile` + FreeRDP3 reale + API Kraken isolata: eventi auth failed/session success in DB/API, nessuna password; cleanup verificato |
| `python scripts/k6_backup_restore_drill.py` | 0 | backup GPG (DB+config+storage) 8,806 s; restore 6,32 s; conteggi/oggetti/config/health verificati; cleanup verificato |
| `python scripts/benchmark_kraken.py` | 0 | tier T0/T1 misurati; steady 39,95 rps, 0 errori, p95 147,31 ms; cleanup verificato |
| `python scripts/k5_browser_smoke.py` | 0 | Edge headless reale su Kraken standalone isolato: 10 check verdi (dashboard, timeline, Escape/focus, report C++, skip link, tab da tastiera, telemetria, viewer 403); 0 errori console/pagina; cleanup verificato |
| `SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` | 0 | compileall, JS syntax, secret scan 183 file 0 finding, unit 261/2 skipped, integration 55, compose config, SBOM 33 componenti |
| `python -m pip_audit -r requirements.txt` | 1 | 1 finding aperto: `pillow` 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9; 13.1.0 dichiarata ma non pubblicata su PyPI, `fix_versions=[]`; transitiva via `reportlab`, non importata da codice Kraken |

I test unit/integration usano SQLite temporaneo e Redis finto
(`tests/conftest.py`); le prove reali con PostgreSQL/Redis/MinIO/Edge/xrdp
sono negli script e in `docs/KRAKEN_REAL_INTEGRATION.md`.

## 2. Matrice claim → implementazione → test → evidenza

| Claim | Implementazione | Test presenti | Evidenza / prova | Limite aperto | Stato |
|---|---|---|---|---|---|
| Standalone e suite | `services/kraken/docker-compose.yml`, `packaging/server/{kraken,aegis-suite}/`, `packaging/server/aegis-suite/wire.sh`, `app/main.py` | `tests/integration/test_health.py`, `test_ui_mount.py`, `test_compose_exposure.py`; packaging fuori perimetro | compose config pass; browser smoke reale su Kraken standalone isolato; suite non toccata | Clean install/boot/join/upgrade/uninstall da host puliti e join Aegis-first→Kraken non eseguiti; file condivisi di suite non modificati | `partial` |
| SSO e ruoli | `app/core/rbac.py`, `app/services/audit.py`, endpoint riscritti, migrazione `0008`, `docs/KRAKEN_RBAC.md` | `tests/unit/test_rbac.py`, `tests/integration/test_sso.py`, `test_auth_flow.py`, `test_k3_residuals.py`, browser smoke viewer | unit/integration verdi; migrazione 0008 upgrade/backfill/downgrade su SQLite e 0001→0009 reale su Postgres; Redis reale blacklist/refresh/SSO monouso; browser viewer: upload 403, timeline 403, errore permesso visibile | SSO browser in suite reale non provato; audit senza retention/tamper-proof; secret rotation non esercitata dal vivo | `partial` |
| Retention file analysis | `app/services/retention.py`, `object_store.py`, `report_pro.py`, `ops.py` (`GET /ops/storage`), UI `analysis`/`reports`, `docs/KRAKEN_RETENTION.md` | `test_retention.py`, `test_retention_job.py`, `test_retention_k2.py` (12 test) | retention K2 su Postgres reale; MinIO/S3 reale: upload, analisi, DELETE verificato in MinIO, retention rimuove job+oggetto (172 B, audit), failure isolation con MinIO fermo (upload 503 in 6,29 s; health/campaigns/jobs/ingest 200/201); SQLite e storage locale | S3 versioning/object lock non provati; quota su volumi grandi, SSD/CoW e restore su host diverso non provati; UI retention non provata in browser | `partial` |
| Outbox Kraken→Aegis | `app/services/outbox.py`, `aegis_ingest.py`, tabella `outbox` | `test_outbox.py`, `test_aegis_ingest.py` | test unit/integration verdi; benchmark con outbox disabilitato (`outbox=0`) | Interop live con Brain, secret rotation, outage/replay/dedup reali non eseguiti; nessun claim exactly-once | `partial` |
| Sensor fidelity | `honeypot/sensors/`, `honeypot/runner.py` (enrollment+heartbeat), `honeypot/telemetry.py`, `/api/v1/sensors/telemetry`, `GET /ops/sensors/telemetry`, migrazione `0009`, `app/core/redaction.py`, `/events/{id}/timeline`, `docs/KRAKEN_SENSOR_TELEMETRY.md` | `test_ftp_sensor.py`, `test_http_sensor.py`, `test_smb_rdp_sensors.py`, `test_smb_engine.py`, `test_runner_health.py`, `test_profiles_and_scenarios.py`, `test_rdp_log_shipper.py` (10 test), `test_source_ip_linux.py` (skip Windows), `test_sensor_telemetry_k3.py` (9), `test_k3_residuals.py` (10), browser smoke | sensori reali HTTP/FTP/RDP/SSH/Telnet/SMB su socket locali con telemetria; runner reale SSH+HTTP nel benchmark; timeline redatta con provenance e dialog browser; enrollment con `X-Sensor-Key`; RDP live con xrdp+FreeRDP3: `RDP authentication failed` e `RDP session success` in DB/API, `Session started successfully` su display 10, password assenti | RDP live verificato; VM/high-interaction e visione desktop interattiva non provati; timestamp per-comando = insert time; ricarica profilo a caldo assente; redazione lessicale best-effort | `partial` |
| File analysis (triage statico) | `app/services/file_analysis.py`, `static_triage.py`, `detonation.py`, `ops.py`, UI `analysis.js`, `docs/KRAKEN_STATIC_TRIAGE.md` | `test_file_analysis.py`, `test_analysis_engines.py`, `test_static_cpp.py` (9), browser smoke | triage bounded con stato/giudizio/coverage/limiti/confidenza; upload reale C++ via API e browser con storage locale e S3/MinIO reale; report `complete`/`no_indicators_in_declared_checks`, SHA-256 corretto, nessun `clean`; benchmark 4/4 job | Parser solo lessicale per sorgenti; PE/ELF/ZIP restano `partial` demandati ad Aegis/detonatore; detonazione dinamica bloccata da VM; nessun claim antivirus | `partial` |
| Sorgente C/C++ | `static_triage.py` + integrazione `file_analysis.py` | `test_static_cpp.py` (calcolatrice benigna, malformato, indicatori sintetici, limiti, vuoto/binario/PE, testo, no-exec/AST, job reale, UI) | calcolatrice C++ completa e leggibile in API e browser; `calc.add` non è più dominio IOC; findings con riga/severità/evidenza; nessun import di processo nel modulo, nessun file creato da `system(...)` nei test | Copertura lessicale (niente preprocessore/semantica); nessun fuzzing corpus | `verified` |
| CAPE sandbox | `detonation.py` (provider `cape`/`http`), `.env.example`, `docs/KRAKEN_DETONATION.md` | `test_detonation_cape.py`, `test_detonation_http_live.py` | prova live storica 2026-12-20 su VM Windows 11 (benigni); qui provider non configurato e mostrato `not available` nelle capability | Host KVM/VM non disponibile per nuova prova; profilo opzionale/non disponibile; nessun fallback a `clean` | `partial` / `blocked` (host) |
| Native lab | `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, endpoint `lab.py`, `lab_topologies/` | `test_lab_wave7.py` (13) | unit verdi; `docs/benchmarks/5.0/kraken-lab.md` storico | Lab locale bounded (loopback, 1 run, 500 eventi, evidenza in memoria fino a stop); non è cyber-range multi-host | `partial` |
| Deception high-interaction | `honeypot/`, `rdp/` (xrdp+XFCE), `vm_preflight.py`, `GET /api/v1/ops/runtime/vm-preflight` | `test_smb_rdp_sensors.py`, `test_rdp_log_shipper.py`, `test_vm_preflight_k3b.py` (5), `scripts/k3_rdp_live_probe.py`, browser smoke | RDP reale: immagine ricostruita da `rdp/Dockerfile` (xorgxrdp+dbus), login errato e corretto con FreeRDP3, sessione X avviata, eventi in API/DB, nessuna password; preflight read-only: `available=false`, profili `not available`; timeline/redazione/dialog reali | Provisioning VM, isolamento/egress, VM disposable, test escape non eseguibili: richiedono host KVM/VM non disponibile | `partial` / `blocked` (VM) |
| Dynamic analysis gestita | `detonation.py`, `file_analysis.py`, `analysis-capabilities`, preflight VM | `test_analysis_engines.py`, `test_detonation_cape.py`, `test_vm_preflight_k3b.py` | provider down → `not available`, static sempre disponibile, nessun `clean`; preflight esplicito | Wizard/provisioning K3b e run CAPE reale non eseguiti; host VM assente | `blocked` (VM) / `partial` |
| Lab cyber-range multi-host | nessun backend multi-host; solo native lab locale | `test_lab_wave7.py` | nessuna prova multi-host | Topologia multi-host reale, isolamento/egress, ruoli/team, scoring/report, cleanup/restart e capacità non implementati/provati | `not proven` |
| Alert/evidence quality | UI/template Kraken, `/ops`, eventi/timeline, report, tabelle testuali grafici, errori per pannello | `test_report_pro_escaping.py`, `test_schema.py`, `test_ops_fleet.py`, `test_ui_k5.py` (7), `test_static_cpp.py`, `test_k3_residuals.py`, browser smoke | report C++ con stato/coverage/limiti/righe/offset in browser; timeline con fatti, provenance, redazione, password solo presenza; errori per pannello dashboard con Retry, tab operations da tastiera, skip link, Escape riporta focus; grafici con tabelle equivalenti; 10 check browser verdi, 0 errori console/pagina | Fatti/inferenze/ignoto e link evidenze non uniformati su tutte le viste; severità vs confidenza da rifinire su dashboard/alert | `partial` |
| UI analyst | `app/templates/*.html`, `app/static/js/*.js` | `tests/integration/test_ui_mount.py`, `test_api.py`, `test_ui_k5.py` (7), `test_k3_residuals.py`, `test_static_cpp.py`, `scripts/k5_browser_smoke.py` | browser reale Edge 159 standalone: 10 check (login, dashboard, timeline, Escape+focus, upload/report C++, skip link, tab keyboard Arrow/Home/End, telemetria, viewer 403, Escape report); 0 errori console/pagina; screenshot generati | E2E su suite Aegis+Kraken, SSO reale browser, failure isolation, cockpit Aegis e screen reader con tecnologia assistiva reale non eseguiti; Chrome assente, usato Edge | `partial` |
| Capacity | `scripts/benchmark_kraken.py`, `docs/KRAKEN_BENCHMARK.md` | harness riproducibile (non test unit) | workload tier Kraken T0/T1 con soglie proprie; idle 139,31 MB RSS / p95 6,57 ms; steady 39,95 rps 0 errori p95 147,31 ms; burst 120 richieste 0 errori; recovery 19,93 rps p95 64,67 ms; sensori+analisi reali; cleanup verificato | Un solo host Windows, 8 s di carico, niente VM/HA/multi-host, niente prova Compose containerizzata; target Aegis 5.000 eventi/s non applicato a Kraken; eventuale obiettivo Kraken 5.000 eventi/s richiederebbe nuovo benchmark documentato | `verified` (tier T0/T1 single-node) / K8s `blocked` |
| Backup/restore | `scripts/backup.sh`, `restore.sh`, `k6_backup_restore_drill.py`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md` | drill reale (script) + test unit esistenti retention/storage | backup cifrato AES256 DB+config+storage con checksum; restore reale Postgres 16: conteggi, oggetti, config, schema 0009, health ok; RTO 6,32 s; cleanup verificato | RPO dichiarato non misurato (nessuno scheduler); volumi grandi, S3/MinIO e restore su host diverso/Windows pulito non provati | `verified` (drill minimo) / limiti aperti |
| K8 CI, freeze e release | `scripts/ci_check.sh`, `generate_sbom.py`, `secret_scan.py`, `docs/KRAKEN_CI_RELEASE.md` | `ci_check.sh` (eccetto audit) | gate locali verdi tranne pip-audit; SBOM CycloneDX 1.5 (33 componenti); secret scan 183 file 0 finding; compose config pass; import Python 3.11 verificato | `pillow` 13.0.0 CVE aperto senza fix installabile (13.1.0 non su PyPI); workflow CI condiviso da coordinare; security review indipendente sul tree congelato da fare; pacchetti/clean install non provati | `partial` |
| K8s/HA | chart Helm copre solo Aegis (fuori perimetro Kraken) | — | — | Kraken su Kubernetes/HA multi-host non incluso e non dichiarato; decisione dopo benchmark dedicato | `blocked` / fuori scope |

## 3. Backlog deduplicato (stato al 2026-12-25)

| ID | Fase | Outcome | Stato |
|---|---|---|---|
| K1-RBAC | K1 | Ruoli viewer/analyst/admin, matrice permessi, object authorization, test 403 | chiuso in K1; browser viewer 403 verificato |
| K1-SSO | K1 | Assertion SSO monouso/aud/iss, promozione admin governata e auditata, revoca sessione | chiuso localmente; SSO browser suite aperto |
| K2-RET | K2 | Retention 30/90 giorni, quota 5 GiB, storage locale/S3, `MALWARE_DIR`, audit e UI | implementato e provato su Postgres reale + MinIO reale (upload/delete/retention/failure isolation); versioning/object lock e UI retention in browser aperti |
| K3-SENS | K3 | Telemetria protocolli, peer/sessione/provenance, errori/drop/lag, redazione, timeline, enrollment | codice e test reali completati (HTTP/FTP/RDP-banner/SSH/Telnet/SMB, runner, browser); RDP live E2E verificato con FreeRDP3 + target Docker; high-interaction VM aperto |
| K3b-VM | K3b | Preflight/provisioning runtime VM, limiti, reset/cleanup; altrimenti `not available` | preflight read-only + profili `not available` fatti; provisioning/isolamento bloccati da host KVM/VM |
| K4-STATIC | K4 | Triage statico C/C++ leggibile e bounded, fixture, stato/giudizio separati | chiuso e verificato (API + browser reale + benchmark) |
| K4-DYN | K4 | Provider dinamico dietro runtime K3b, hash/timeout/errori/cleanup, nessun fallback a `clean` | bloccato da host VM; static disponibile, profilo `not available` |
| K4b-LAB | K4b | Cyber-range multi-host ripetibile, schema/API versionati, isolamento/egress, scoring/report/cleanup | aperto, bloccato da risorse multi-host |
| K5-UI | K5 | Errori per pannello, tab/keyboard, grafici accessibili, stati down/403, E2E build esatto | parziale: errori per pannello, tab/keyboard, skip link, Escape/focus, browser smoke 10 check verdi; E2E suite/SSO/failure isolation e screen reader reale aperti |
| K6-PKG | K6 | Pacchetti separati, join guidato, backup/restore Kraken cifrato, runbook | parziale: backup/restore drill reale + runbook fatti; pacchetti/clean install/join restano aperti/da coordinare |
| K7-BENCH | K7 | Workload e benchmark Compose Kraken-on (idle, steady, burst, recovery), limiti e soglie | parziale: workload tier T0/T1 e soglie Kraken propri definite e misurate su host singolo; Compose containerizzato/HA restano aperti; 5.000 eventi/s Aegis non applicato |
| K8-CI | K8 | CI sul candidato, security review sul tree congelato, release gate | parziale: gate locali + SBOM + secret scan + delta review interna; Pillow 13.0.0 senza fix PyPI (13.1.0 non pubblicata) e audit rosso; workflow condiviso da coordinare, review indipendente da fare |

## 4. Documenti ed evidenza di questo passaggio

- `docs/KRAKEN_STATIC_TRIAGE.md` (K4)
- `docs/KRAKEN_SENSOR_TELEMETRY.md` (K3 + residui)
- `docs/KRAKEN_RETENTION.md` (K2, MinIO reale)
- `docs/KRAKEN_RBAC.md` (K1)
- `docs/KRAKEN_REAL_INTEGRATION.md` (Postgres/Redis/MinIO/browser/RDP reali, pulizia Docker)
- `docs/KRAKEN_BENCHMARK.md` (K7, workload tier T0/T1, soglie e numeri)
- `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md` (K6)
- `docs/KRAKEN_VM_RUNTIME.md` (K3b preflight e blocker)
- `docs/KRAKEN_CI_RELEASE.md` (K8 e finding Pillow)
- `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 (delta review 2026-12-25)
- `docs/PLAN_5.0/STATUS.md` (blocco append-only 2026-12-25 finale)

## 5. Note di perimetro

- La fonte funzionale è il piano operativo Kraken 5.0
  (`docs/KRAKEN_5.0_ACTION_PLAN.md`); il piano Aegis è usato solo per il
  protocollo di coordinamento (§3).
- Il target Aegis 100 host / 5.000 eventi/s non è un requisito di Kraken e non
  è dichiarato come capacità Kraken. Il tier T1 Kraken copre solo il profilo
  single-node misurato.
- Nessun test mutativo sullo stack condiviso `aegis-w3` o sul soak
  `aegis-gate`; per prove Docker sono stati usati progetto, reti, volumi e
  porte dedicati, rimossi e verificati. Lo stack condiviso ha mostrato
  conteggi variabili (20, 26, 22 container) per attività esterne, mai
  modificate dagli script Kraken.
- Nessun file di codice Aegis, frontend, sensore condiviso, CI condiviso o
  packaging è stato modificato in questo passaggio.
- Le misure storiche (`consumption.md`, `KRAKEN_LAB.md`, `KRAKEN_DETONATION.md`)
  sono contesto, non pass sul candidato.
- **Kraken non è GA-ready**: il piano KRAKEN_5.0_ACTION_PLAN.md ha gate
  obbligatori ancora aperti o bloccati (suite/clean install/join, VM/K3b/K4b,
  CAPE, audit dipendenze pulito su Pillow 13.0.0, security review indipendente
  sul tree congelato, K8s/HA e Compose containerizzato, E2E suite/SSO/failure
  isolation/screen reader). S3/MinIO e RDP live sono ora verificati e non sono
  più blocker.
