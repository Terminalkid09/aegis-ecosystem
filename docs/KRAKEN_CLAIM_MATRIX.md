# Kraken 5.0 — matrice claim, implementazione, test ed evidenza (K0, aggiornata 2026-12-25)

Data: 2026-12-25. Branch: `feat/kraken`, commit base `532eda3`; commit codice
verificati: `4b9ecc9` (S3/MinIO reale), `871acab` (UI errori/accessibilità),
`f5af8e6` (import Python 3.11), `4a82b62` (RDP live), `d001a67` (chiavi
effimere probe RDP), `69e7edf` (rimozione file temporaneo dopo upload S3),
`cc32238` (esito credenziale RDP persistito), `3a42220` (evidenza cleanup
isolata senza assert globale), `4575f97` (rimozione oggetto se il commit del
job fallisce), `7b62874` (limiti body/rate upload), `5f1c309` (limite
concorrenza analisi), `26cf138` (cleanup cancellazione e oggetti orfani),
oltre ai commit `0722423`–`4516fd2` già verificati. Ambito:
solo prodotto Kraken. La matrice non certifica la GA:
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
| `python -m pytest tests/unit -q --no-cov` | 0 | 276 passed, 2 skipped (50,76 s); +6 test di regressione audit e +9 test follow-up (5 upload limiti, 1 cleanup upload, 1 concorrenza, 2 retention orfani); `test_source_ip_linux.py` skippato su Windows (Linux-only) |
| `python -m pytest tests/integration -q --no-cov` | 0 | 55 passed (15,94 s) |
| import `app.main` con Python 3.11.18 in container + worktree montato | 0 | `PY311_IMPORT_OK`; corretto `NameError` su `Optional` in `metrics.py` (era mascherato da Python 3.15) |
| `python scripts/k2_real_integration.py` | 0 | Postgres 16 + Redis 7 reali in Docker isolato; migrazioni 0001→0009→0008→0009; retention K2; blacklist/refresh/SSO Redis; cleanup verificato |
| `python scripts/k2_s3_real_integration.py` | 0 | MinIO reale isolato: upload/analisi/delete/retention S3 verificati; failure isolation con MinIO fermo; cleanup verificato |
| `python scripts/k3_rdp_live_probe.py` | 0 | rerun audit 2026-12-25: xrdp ricostruito da `rdp/Dockerfile` + FreeRDP3 reale + API Kraken isolata; 5 eventi auth failed/session success in DB/API, `credential_success=true` persistito, nessuna password, `images_removed=true`, `own_running` vuoto, cleanup pulito, stack condiviso 20→20 |
| `python scripts/k2_s3_real_integration.py` (rerun audit) | 0 | MinIO reale isolato: upload 172 B, analisi `complete`, delete verificato, retention job+oggetto, MinIO fermo upload 503 in 6,223 s e health/ingest 200/201; `leftovers`/`own_running` vuoti, cleanup pulito, stack condiviso 22→22 |
| `python scripts/k2_s3_real_integration.py` (follow-up 2026-12-25) | 0 | MinIO reale isolato dopo `26cf138`: upload 172 B, analisi `complete`, delete verificato, retention job+oggetto (job `analysis-7be71e5ea09a` rimosso, job fresco conservato), MinIO fermo upload 503 in 6,218 s e health/ingest 200/201; `shared_stack` 24→24, `leftovers`/`own_running` vuoti, `clean=true`; immagine MinIO temporanea rimossa |
| `pytest scripts/tests/test_server_packaging.py -q --no-cov` + `sh -n` + YAML parse | 0 | 17 test statici condivisi pass; 8 script Kraken `sh -n` OK; compose packaging YAML valido (9 servizi); nessuna modifica a packaging condiviso |
| `python scripts/k6_backup_restore_drill.py` | 0 | backup GPG (DB+config+storage) 8,806 s; restore 6,32 s; conteggi/oggetti/config/health verificati; cleanup verificato |
| `python scripts/benchmark_kraken.py` | 0 | tier T0/T1 misurati; steady 39,95 rps, 0 errori, p95 147,31 ms; cleanup verificato |
| `python scripts/k5_browser_smoke.py` | 0 | Edge headless reale su Kraken standalone isolato: 10 check verdi (dashboard, timeline, Escape/focus, report C++, skip link, tab da tastiera, telemetria, viewer 403); 0 errori console/pagina; cleanup verificato |
| `SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` | 0 | compileall, JS syntax, secret scan 183 file 0 finding, unit 276/2 skipped, integration 55, compose config, SBOM 33 componenti |
| `python -m pip_audit -r requirements.txt --progress-spinner off` | 1 | 1 finding aperto: `pillow` 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 (severità GHSA moderate, CWE-190); `Fix Versions` vuoto; `pip index versions pillow` LATEST 13.0.0, 13.1.0 non pubblicata su PyPI (JSON release HTTP 404); advisory GitHub verificata 2026-12-25: `Affected versions <= 13.0.0`, `Patched versions None`, CVSS 5.7 locale/high complexity; upstream fix PR #10641 commit f1d7ae17 mergiato; transitiva via `reportlab==4.2.0` (`pillow>=9.0.0`), nessun uso PIL/ImageMath in Kraken |

I test unit/integration usano SQLite temporaneo e Redis finto
(`tests/conftest.py`); le prove reali con PostgreSQL/Redis/MinIO/Edge/xrdp
sono negli script e in `docs/KRAKEN_REAL_INTEGRATION.md`.

## 2. Matrice claim → implementazione → test → evidenza

| Claim | Implementazione | Test presenti | Evidenza / prova | Limite aperto | Stato |
|---|---|---|---|---|---|
| Standalone e suite | `services/kraken/docker-compose.yml`, `packaging/server/{kraken,aegis-suite}/`, `packaging/server/aegis-suite/wire.sh`, `app/main.py` | `tests/integration/test_health.py`, `test_ui_mount.py`, `test_compose_exposure.py`; `scripts/tests/test_server_packaging.py` (17 statici, read-only); packaging fuori perimetro modifiche | compose config pass; browser smoke reale su Kraken standalone isolato; packaging statico: 8 script `sh -n` OK, YAML compose valido, 17 test condivisi pass; suite non toccata | Clean install/boot/join/upgrade/uninstall da host puliti e join Aegis-first→Kraken non eseguiti; compose confezionato passa solo `KRAKEN_OBJECT_STORE_BACKEND` (mancano variabili S3) e RDP non ha `cap_drop: ALL`; file condivisi non modificati | `partial` |
| SSO e ruoli | `app/core/rbac.py`, `app/services/audit.py`, endpoint riscritti, migrazione `0008`, `docs/KRAKEN_RBAC.md` | `tests/unit/test_rbac.py`, `tests/integration/test_sso.py`, `test_auth_flow.py`, `test_k3_residuals.py`, browser smoke viewer | unit/integration verdi; migrazione 0008 upgrade/backfill/downgrade su SQLite e 0001→0009 reale su Postgres; Redis reale blacklist/refresh/SSO monouso; browser viewer: upload 403, timeline 403, errore permesso visibile | SSO browser in suite reale non provato; audit senza retention/tamper-proof; secret rotation non esercitata dal vivo | `partial` |
| Retention file analysis | `app/services/retention.py`, `object_store.py`, `report_pro.py`, `ops.py` (`GET /ops/storage`), UI `analysis`/`reports`, `docs/KRAKEN_RETENTION.md` | `test_retention.py`, `test_retention_job.py`, `test_retention_k2.py` (14 test), `test_file_analysis.py::test_s3_upload_cleans_local_temp_file`, `test_upload_cleanup.py`, `test_upload_limits.py`, `test_analysis_concurrency.py`, `test_ops_upload_cleanup.py` | retention K2 su Postgres reale; MinIO/S3 reale (rerun audit): upload 172 B, analisi `complete`, DELETE verificato, retention rimuove job+oggetto (172 B, audit), failure isolation con MinIO fermo (upload 503 in 6,223 s; health/campaigns/jobs/ingest 200/201); fix `69e7edf` rimuove il file temporaneo `upload-*` dopo upload S3; fix `4575f97` cancella l'oggetto se audit/commit del job fallisce; fix `26cf138` rimuove `upload-*` anche su cancellazione/errore e riconcilia oggetti orfani con chiave API oltre `FILE_ANALYSIS_UPLOAD_STALE_HOURS` in storage locale e S3 con verifica; SQLite e storage locale | Chiavi legacy/non API fuori dalla riconciliazione; se listing/delete fallisce errore+audit e retry; la quota resta applicata dal ciclo retention, non è admission control; S3 versioning/object lock non provati; quota su volumi grandi, SSD/CoW e restore su host diverso non provati; UI retention non provata in browser | `partial` |
| Cleanup risorse e failure | `object_store.py` (`store_upload`), `ops.py` (`create_analysis_job`), `scripts/isolated_docker.py` (`cleanup_evidence`), script `k2*`/`k3*`/`k5*`/`k6*`/`benchmark` | `test_file_analysis.py`, `test_ops_upload_cleanup.py`, `test_cleanup_evidence.py` (3), `test_rdp_live_probe` via rerun live | cleanup verificato solo su risorse proprie (`leftovers`, `own_running`, `images_removed`); variazioni esterne dello stack condiviso registrate in `added_outside`/`removed_outside`; rerun S3 e RDP: `clean=true`, `images_removed=true`, stack 22→22 e 20→20 | Cleanup di risorse Docker di altri processi non è sotto controllo Kraken; immagini base (`ubuntu:24.04`, `elestio/minio:latest`) vanno scaricate per i rerun | `verified` (script di prova) |
| Outbox Kraken→Aegis | `app/services/outbox.py`, `aegis_ingest.py`, tabella `outbox` | `test_outbox.py`, `test_aegis_ingest.py` | test unit/integration verdi; benchmark con outbox disabilitato (`outbox=0`) | Interop live con Brain, secret rotation, outage/replay/dedup reali non eseguiti; nessun claim exactly-once | `partial` |
| Sensor fidelity | `honeypot/sensors/`, `honeypot/runner.py` (enrollment+heartbeat), `honeypot/telemetry.py`, `/api/v1/sensors/telemetry`, `GET /ops/sensors/telemetry`, migrazione `0009`, `app/core/redaction.py`, `/events/{id}/timeline`, `docs/KRAKEN_SENSOR_TELEMETRY.md` | `test_ftp_sensor.py`, `test_http_sensor.py`, `test_smb_rdp_sensors.py`, `test_smb_engine.py`, `test_runner_health.py`, `test_profiles_and_scenarios.py`, `test_rdp_log_shipper.py` (10 test), `test_rdp_credential_success.py`, `test_source_ip_linux.py` (skip Windows), `test_sensor_telemetry_k3.py` (9), `test_k3_residuals.py` (10), browser smoke | sensori reali HTTP/FTP/RDP/SSH/Telnet/SMB su socket locali con telemetria; runner reale SSH+HTTP nel benchmark; timeline redatta con provenance e dialog browser; enrollment con `X-Sensor-Key`; RDP live con xrdp+FreeRDP3 (rerun audit): `RDP authentication failed` e `RDP session success` in DB/API, `credential_success=false/true` persistito in `CredentialAttempt.success`, `Session started successfully` su display 10, password assenti, `images_removed=true` | RDP live verificato; VM/high-interaction e visione desktop interattiva non provati; timestamp per-comando = insert time; ricarica profilo a caldo assente; redazione lessicale best-effort | `partial` |
| File analysis (triage statico) | `app/services/file_analysis.py`, `static_triage.py`, `detonation.py`, `ops.py`, UI `analysis.js`, `docs/KRAKEN_STATIC_TRIAGE.md` | `test_file_analysis.py`, `test_analysis_engines.py`, `test_static_cpp.py` (9), `test_ops_upload_cleanup.py`, `test_upload_limits.py`, `test_analysis_concurrency.py`, browser smoke | triage bounded con stato/giudizio/coverage/limiti/confidenza; upload reale C++ via API e browser con storage locale e S3/MinIO reale; report `complete`/`no_indicators_in_declared_checks`, SHA-256 corretto, nessun `clean`; benchmark 4/4 job; limiti: upload max 64 MiB effettivo via middleware API e proxy nginx di sviluppo (`7b62874`), rate limit upload 60/min per IP client (`RATE_LIMIT_DEFAULT`), concorrenza analisi max 2 per processo (`FILE_ANALYSIS_MAX_CONCURRENT`, `5f1c309`), timeout 30 s, worker batch 20, container 1 CPU/1 GiB/300 pids | Parser solo lessicale per sorgenti; PE/ELF/ZIP restano `partial` demandati ad Aegis/detonatore; detonazione dinamica bloccata da VM; nessun claim antivirus; quota applicata dal ciclo retention orario (non admission control); nessun test di esaurimento concorrenza/quota oltre T1 | `partial` |
| Sorgente C/C++ | `static_triage.py` + integrazione `file_analysis.py` | `test_static_cpp.py` (calcolatrice benigna, malformato, indicatori sintetici, limiti, vuoto/binario/PE, testo, no-exec/AST, job reale, UI) | calcolatrice C++ completa e leggibile in API e browser; `calc.add` non è più dominio IOC; findings con riga/severità/evidenza; nessun import di processo nel modulo, nessun file creato da `system(...)` nei test | Copertura lessicale (niente preprocessore/semantica); nessun fuzzing corpus | `verified` |
| CAPE sandbox | `detonation.py` (provider `cape`/`http`), `.env.example`, `docs/KRAKEN_DETONATION.md` | `test_detonation_cape.py`, `test_detonation_http_live.py` | prova live storica 2026-12-20 su VM Windows 11 (benigni); qui provider non configurato e mostrato `not available` nelle capability | Host KVM/VM non disponibile per nuova prova; profilo opzionale/non disponibile; nessun fallback a `clean` | `partial` / `blocked` (host) |
| Native lab | `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, endpoint `lab.py`, `lab_topologies/` | `test_lab_wave7.py` (13) | unit verdi; `docs/benchmarks/5.0/kraken-lab.md` storico | Lab locale bounded (loopback, 1 run, 500 eventi, evidenza in memoria fino a stop); non è cyber-range multi-host | `partial` |
| Deception high-interaction | `honeypot/`, `rdp/` (xrdp+XFCE), `vm_preflight.py`, `GET /api/v1/ops/runtime/vm-preflight` | `test_smb_rdp_sensors.py`, `test_rdp_log_shipper.py`, `test_vm_preflight_k3b.py` (5), `scripts/k3_rdp_live_probe.py`, browser smoke | RDP reale: immagine ricostruita da `rdp/Dockerfile` (xorgxrdp+dbus), login errato e corretto con FreeRDP3, sessione X avviata, eventi in API/DB, nessuna password; preflight read-only: `available=false`, profili `not available`; timeline/redazione/dialog reali | Provisioning VM, isolamento/egress, VM disposable, test escape non eseguibili: richiedono host KVM/VM non disponibile | `partial` / `blocked` (VM) |
| Dynamic analysis gestita | `detonation.py`, `file_analysis.py`, `analysis-capabilities`, preflight VM | `test_analysis_engines.py`, `test_detonation_cape.py`, `test_vm_preflight_k3b.py` | provider down → `not available`, static sempre disponibile, nessun `clean`; preflight esplicito | Wizard/provisioning K3b e run CAPE reale non eseguiti; host VM assente | `blocked` (VM) / `partial` |
| Lab cyber-range multi-host | nessun backend multi-host; solo native lab locale | `test_lab_wave7.py` | nessuna prova multi-host | Topologia multi-host reale, isolamento/egress, ruoli/team, scoring/report, cleanup/restart e capacità non implementati/provati | `not proven` |
| Alert/evidence quality | UI/template Kraken, `/ops`, eventi/timeline, report, tabelle testuali grafici, errori per pannello | `test_report_pro_escaping.py`, `test_schema.py`, `test_ops_fleet.py`, `test_ui_k5.py` (7), `test_static_cpp.py`, `test_k3_residuals.py`, browser smoke | report C++ con stato/coverage/limiti/righe/offset in browser; timeline con fatti, provenance, redazione, password solo presenza; errori per pannello dashboard con Retry, tab operations da tastiera, skip link, Escape riporta focus; grafici con tabelle equivalenti; 10 check browser verdi, 0 errori console/pagina | Fatti/inferenze/ignoto e link evidenze non uniformati su tutte le viste; severità vs confidenza da rifinire su dashboard/alert | `partial` |
| UI analyst | `app/templates/*.html`, `app/static/js/*.js` | `tests/integration/test_ui_mount.py`, `test_api.py`, `test_ui_k5.py` (7), `test_k3_residuals.py`, `test_static_cpp.py`, `scripts/k5_browser_smoke.py` | browser reale Edge 159 standalone: 10 check (login, dashboard, timeline, Escape+focus, upload/report C++, skip link, tab keyboard Arrow/Home/End, telemetria, viewer 403, Escape report); 0 errori console/pagina; screenshot generati | E2E su suite Aegis+Kraken, SSO reale browser, failure isolation, cockpit Aegis e screen reader con tecnologia assistiva reale non eseguiti; Chrome assente, usato Edge | `partial` |
| Capacity | `scripts/benchmark_kraken.py`, `docs/KRAKEN_BENCHMARK.md` | harness riproducibile (non test unit) | workload tier Kraken T0/T1 con soglie proprie; idle 139,31 MB RSS / p95 6,57 ms; steady 39,95 rps 0 errori p95 147,31 ms; burst 120 richieste 0 errori; recovery 19,93 rps p95 64,67 ms; sensori+analisi reali; cleanup verificato; limiti concorrenza: 2 analisi per processo (`5f1c309`), upload rate limit 60/min e body 64 MiB effettivo (`7b62874`), worker batch 20, timeout 30 s, container 1 CPU/1 GiB/300 pids API; misure T0/T1 del commit `4516fd2` non rieseguite dopo i fix | Un solo host Windows, 8 s di carico, niente VM/HA/multi-host, niente prova Compose containerizzata; nessun test di esaurimento oltre T1 né nuova misura di throughput dopo i fix; target Aegis 5.000 eventi/s non applicato a Kraken; eventuale obiettivo Kraken 5.000 eventi/s richiederebbe nuovo benchmark documentato | `verified` (tier T0/T1 single-node) / K8s `blocked` |
| Backup/restore | `scripts/backup.sh`, `restore.sh`, `k6_backup_restore_drill.py`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md` | drill reale (script) + test unit esistenti retention/storage | backup cifrato AES256 DB+config+storage con checksum; restore reale Postgres 16: conteggi, oggetti, config, schema 0009, health ok; RTO 6,32 s; cleanup verificato | RPO dichiarato non misurato (nessuno scheduler); volumi grandi, S3/MinIO e restore su host diverso/Windows pulito non provati | `verified` (drill minimo) / limiti aperti |
| K8 CI, freeze e release | `scripts/ci_check.sh`, `generate_sbom.py`, `secret_scan.py`, `docs/KRAKEN_CI_RELEASE.md` | `ci_check.sh` (eccetto audit) | gate locali verdi tranne pip-audit; unit 276/2 skipped, integration 55; SBOM CycloneDX 1.5 (33 componenti); secret scan 183 file 0 finding; compose config pass; import Python 3.11 verificato | `pillow` 13.0.0 CVE aperto senza fix installabile (13.1.0 non su PyPI/HTTP 404, advisory GitHub `Patched versions None`, `pip_audit` exit 1); workflow CI condiviso da coordinare; security review indipendente sul tree congelato da fare; pacchetti/clean install non provati | `partial` |
| K8s/HA | chart Helm copre solo Aegis (fuori perimetro Kraken) | — | — | Kraken su Kubernetes/HA multi-host non incluso e non dichiarato; decisione dopo benchmark dedicato | `blocked` / fuori scope |

## 3. Backlog deduplicato (stato al 2026-12-25)

| ID | Fase | Outcome | Stato |
|---|---|---|---|
| K1-RBAC | K1 | Ruoli viewer/analyst/admin, matrice permessi, object authorization, test 403 | chiuso in K1; browser viewer 403 verificato |
| K1-SSO | K1 | Assertion SSO monouso/aud/iss, promozione admin governata e auditata, revoca sessione | chiuso localmente; SSO browser suite aperto |
| K2-RET | K2 | Retention 30/90 giorni, quota 5 GiB, storage locale/S3, `MALWARE_DIR`, audit e UI | implementato e provato su Postgres reale + MinIO reale (upload/delete/retention/failure isolation; rerun audit); fix file temporaneo S3 `69e7edf`, oggetto orfano su commit fallito `4575f97`, cleanup cancellazione e riconciliazione oggetti orfani local/S3 `26cf138`; versioning/object lock e UI retention in browser aperti |
| K3-SENS | K3 | Telemetria protocolli, peer/sessione/provenance, errori/drop/lag, redazione, timeline, enrollment | codice e test reali completati (HTTP/FTP/RDP-banner/SSH/Telnet/SMB, runner, browser); RDP live E2E rieseguito con FreeRDP3 + target Docker, `credential_success` persistito (`cc32238`); high-interaction VM aperto |
| K3b-VM | K3b | Preflight/provisioning runtime VM, limiti, reset/cleanup; altrimenti `not available` | preflight read-only + profili `not available` fatti; provisioning/isolamento bloccati da host KVM/VM |
| K4-STATIC | K4 | Triage statico C/C++ leggibile e bounded, fixture, stato/giudizio separati | chiuso e verificato (API + browser reale + benchmark) |
| K4-DYN | K4 | Provider dinamico dietro runtime K3b, hash/timeout/errori/cleanup, nessun fallback a `clean` | bloccato da host VM; static disponibile, profilo `not available` |
| K4b-LAB | K4b | Cyber-range multi-host ripetibile, schema/API versionati, isolamento/egress, scoring/report/cleanup | aperto, bloccato da risorse multi-host |
| K5-UI | K5 | Errori per pannello, tab/keyboard, grafici accessibili, stati down/403, E2E build esatto | parziale: errori per pannello, tab/keyboard, skip link, Escape/focus, browser smoke 10 check verdi; E2E suite/SSO/failure isolation e screen reader reale aperti |
| K6-PKG | K6 | Pacchetti separati, join guidato, backup/restore Kraken cifrato, runbook | parziale: backup/restore drill reale + runbook fatti; packaging statico verificato (17 test, script/YAML, read-only); richiesta precisa SK-14 in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md` (S3 env e `cap_drop: ALL` RDP, file condivisi non modificati); clean install/join restano aperti |
| K7-BENCH | K7 | Workload e benchmark Compose Kraken-on (idle, steady, burst, recovery), limiti e soglie | parziale: workload tier T0/T1 e soglie Kraken propri definite e misurate su host singolo (commit `4516fd2`); limiti upload/concorrenza corretti (`7b62874`, `5f1c309`) senza nuovo benchmark; Compose containerizzato/HA restano aperti; 5.000 eventi/s Aegis non applicato |
| K8-CI | K8 | CI sul candidato, security review sul tree congelato, release gate | parziale: gate locali verdi (unit 276/2 skipped, integration 55) + SBOM + secret scan + delta review interna; Pillow 13.0.0 senza fix PyPI (13.1.0 non pubblicata, upstream fix mergiato) e audit rosso exit 1; workflow condiviso da coordinare, review indipendente da fare |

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
- `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md` (richiesta precisa SK-14 per Compose S3 e RDP `cap_drop: ALL`)
- `docs/PLAN_5.0/STATUS.md` (blocco append-only audit finale 2026-12-25)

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
  conteggi variabili (20, 22, 26 container) per attività esterne, mai
  modificati dagli script Kraken; dal commit `3a42220` il cleanup fallisce
  solo per risorse proprie (`leftovers`, `own_running`, e `images_removed`
  per RDP) e registra le variazioni esterne in `added_outside`/`removed_outside`.
- Nessun file di codice Aegis, frontend, sensore condiviso, CI condiviso o
  packaging è stato modificato in questo passaggio.
- Le misure storiche (`consumption.md`, `KRAKEN_LAB.md`, `KRAKEN_DETONATION.md`)
  sono contesto, non pass sul candidato.
- La richiesta di modifica dei file condivisi di packaging (Compose S3 e RDP `cap_drop: ALL`) è in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; nessun file condiviso è stato modificato in questo branch.
- I fix `7b62874`, `5f1c309` e `26cf138` chiudono i limiti Kraken-owned di upload body/rate, concorrenza analisi, cleanup cancellazione e oggetti orfani; non chiudono i gate esterni.
- **Kraken non è GA-ready**: il piano KRAKEN_5.0_ACTION_PLAN.md ha gate
  obbligatori ancora aperti o bloccati (suite/clean install/join, VM/K3b/K4b,
  CAPE, audit dipendenze pulito su Pillow 13.0.0, security review indipendente
  sul tree congelato, K8s/HA e Compose containerizzato, E2E suite/SSO/failure
  isolation/cockpit/screen reader, packaging condiviso SK-14). S3/MinIO e RDP
  live sono verificati (RDP con rerun audit) e non sono più blocker per il
  perimetro container; restano i gate della tabella §6.

## 6. Gate GA: esito verifica di esecutibilità (2026-12-25)

| Gate | Verifica ambiente disponibile | Prerequisito preciso / blocker | Stato |
|---|---|---|---|
| Clean install/upgrade/uninstall Kraken e suite | Host Windows con stack condiviso attivo (non toccabile); WSL Ubuntu: `sudo -n` richiede password, Docker non disponibile in WSL, nessun target pulito dedicato; `/etc/aegis` presente in WSL non usato né modificato | Host/VM disposable Linux con root, systemd, Docker Engine e pacchetti appena costruiti (`.deb`); per Windows host/VM pulito con privilegi di installazione; coordinamento packaging/suite | **bloccato** |
| Join Aegis-first → Kraken | Nessuno stack suite pulito disponibile; lo stack condiviso non va fermato/ricostruito; `scripts/tests/test_server_packaging.py` (17) verifica solo contratti statici | Stack suite disposable con Aegis e Kraken dello stesso commit, `aegisctl join`/`kraken-join.sh`, segreti SSO/ingest reali e utenti di prova | **bloccato** |
| E2E suite, SSO browser, failure isolation, cockpit Aegis | Stack condiviso attivo intoccabile e nessun target suite isolato; browser Edge headless disponibile solo per smoke Kraken standalone | Stack suite isolato approvato, account/SSO reali, test Playwright end-to-end e fault injection controllata; coordinamento con owner suite | **bloccato** |
| Screen reader reale | Windows ha `C:\Windows\System32\Narrator.exe`, ma nessuna sessione assistiva reale automatizzata e NVDA non è in esecuzione/disponibile nel test | Sessione manuale o runner con tecnologia assistiva reale (Narrator/NVDA) e checklist utente; i test ARIA/tastiera esistenti non sostituiscono lo screen reader | **bloccato** |
| K8s / HA multi-host | Host: `kubectl config current-context` → `error: current-context is not set`; nessun `kind`/`minikube`/`helm`; nessun host indipendente | Cluster/contesto Kubernetes approvato o più host indipendenti con reti/storage separati e manifesto Kraken; chart Helm Kraken non esiste (solo Aegis) | **bloccato** |
| VM / K3b / K4b / CAPE / cyber-range | WSL Ubuntu: presenti `qemu-system-x86_64`, `virsh`, `systemctl`, `sudo`, `dpkg-deb`, ma `/dev/kvm` assente, `/var/lib/libvirt/images` vuoto, nessun CAPE, Docker WSL non disponibile, `sudo -n` richiede password; host senza VM/CAPE | Host KVM/VM dedicato con `/dev/kvm`, immagine guest pulita e licenza/media, CAPE installato/isolato, oppure più host indipendenti per cyber-range; nessun dato/servizio condiviso da preservare | **bloccato** |
| Dipendenze (Pillow 13.0.0) | `pip_audit` exit 1; `pip index versions pillow` LATEST 13.0.0; 13.1.0 non pubblicata; fix upstream PR #10641 mergiato; `reportlab==4.2.0` transitivo; nessun import PIL/ImageMath | Pubblicazione di `pillow>=13.1.0` su PyPI, aggiornamento requirements, rerun audit/test; oppure accettazione formale del rischio firmata dal proprietario (non soppressione silenziosa) | **aperto / fail** |
| Security review indipendente e workflow CI condiviso | Revisione interna §10 aggiornata; workflow CI di root non modificato e non eseguibile senza owner; tree non congelato in release | Review indipendente sul tree congelato e approvazione/merge del job CI Kraken da parte dell'owner CI | **bloccato / da coordinare** |
| Packaging S3 e hardening RDP | Statico: 8 script `sh -n` OK, YAML valido, 17 test condivisi pass; composizione Kraken confezionata non passa variabili S3 e RDP non ha `cap_drop: ALL`; richiesta precisa in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, nessun file condiviso modificato | Ownership del packaging assegnata, patch al compose (`KRAKEN_OBJECT_STORE_S3_*` e `cap_drop: ALL` per RDP), test statici aggiornati, clean install/join e RDP live su host pulito | **aperto (SK-14)** |

## 7. Gate GA — prerequisiti e test mancanti (aggiornato 2026-12-25)

Stati: **PASS** solo per prova eseguita su commit corrente e target adatto;
**FAIL** per audit rosso; **SKIP** per gate non eseguito per assenza di target
isolato; **blocked** per risorsa esterna mancante. Kraken non è GA-ready.

| Gate | Evidenza disponibile | Prerequisiti precisi | Test mancanti | Stato |
|---|---|---|---|---|
| Clean install/upgrade/uninstall Kraken standalone (Linux `.deb`, Windows `.msi`) | Statico read-only: 8 script `sh -n` OK, YAML valido, 17 test packaging pass; nessun package installato | Host/VM disposable Linux con root/`sudo -n`, systemd, Docker Engine, pacchetti costruiti dallo stesso commit e host senza dati/servizi condivisi; per Windows VM pulita con privilegi admin e Docker Desktop | Install pulito, primo avvio/health/setup token, upgrade che preserva DB/config/backup, rollback immagine, uninstall con verifica service/file/volumi; nessun test eseguito | **SKIP / blocked** |
| Clean install/upgrade/uninstall suite e join Aegis-first → Kraken | Solo contratti statici (`aegis-suite`/wire/secrets)`; nessuno stack suite pulito | Due host/VM disposable (o host pulito con Aegis poi Kraken) con root/systemd/Docker, pacchetti Aegis/Kraken/suite stesso commit, rete isolata, segreti SSO/ingest temporanei | Install Aegis prima di Kraken, `sudo aegisctl join`, verifica `aegis_shared`, segreti SSO/ingest, login/eventi, upgrade suite, uninstall ordinato; nessun test eseguito | **SKIP / blocked** |
| E2E suite integrata (Aegis + Kraken) | Browser smoke standalone Kraken PASS (10 check, commit `871acab`); nessun browser su suite | Stack suite isolato approvato con Postgres/Redis, Brain/Kraken/frontend, account e dati di prova, browser Playwright; stack `aegis-w3` attivo non va toccato | Playwright end-to-end: navigazione, upload/analysis, eventi/link, cockpit Aegis, errori console; assente | **SKIP / blocked** |
| SSO browser suite | Unit/integration SSO e Redis monouso PASS; viewer browser standalone PASS; nessun IdP/suite browser | Stack suite isolato con `KRAKEN_SSO_SECRET` condiviso, Brain, browser e utenti viewer/analyst/admin di prova | Login delegato reale, asserzione monouso/aud/iss/expiry, replay rifiutato, ruoli, logout/revoca sessione; assente | **SKIP / blocked** |
| Failure isolation suite (Brain/Kraken giù) | MinIO giù in probe S3 follow-up: upload 503, health/ingest 200/201; nessun fault injection suite | Stack suite isolato con controllo stop/restart dei componenti e dati di prova; nessun impatto sullo stack condiviso | Brain giù → outbox Kraken ritenta senza perdita; Kraken giù → Aegis degradato senza errori; DB/Redis/S3 giù in suite; assente | **SKIP / blocked** |
| Cockpit Aegis | UI standalone Kraken con viewer 403, tastiera, skip link, Escape/focus PASS; nessun cockpit suite | Stack suite isolato con Kraken joined e browser autenticato | Pulsante “Open Kraken UI”, redirect SSO, vista di correlazione read-only, permessi e assenza segreti nel DOM; assente | **SKIP / blocked** |
| Screen reader reale | Test ARIA/tastiera automatici e browser smoke non sostituiscono lo screen reader | Sessione manuale o runner con tecnologia assistiva reale (Narrator/NVDA) e checklist utente | Navigazione, form, dialog, skip link, tabelle e messaggi di errore annunciati; assente | **SKIP / blocked** |
| K8s / HA multi-host | Nessun chart Kraken; nessun contesto cluster o host indipendenti | Contesto Kubernetes approvato o più host indipendenti con reti/storage separati e manifesto Kraken | Deploy, failover, HA, soak multi-host, storage condiviso; non implementato/provato | **blocked / fuori scope** |
| VM / K3b / K4b / CAPE / cyber-range | Preflight read-only e provider `not available`; prova live storica CAPE su VM Windows | Host KVM/VM dedicato con `/dev/kvm`, immagine guest pulita e licenza/media CAPE, oppure più host indipendenti | Provisioning/reset VM, isolamento egress, run CAPE reale, cyber-range multi-host; assenti | **blocked** |
| Dipendenze (Pillow 13.0.0) | `pip_audit` exit 1, 1 finding CVE-2026-137940; advisory GitHub `Affected versions <= 13.0.0`, `Patched versions None`; PyPI 13.1.0 HTTP 404; transitiva `reportlab==4.2.0`; nessun import PIL/ImageMath | Pubblicazione di `pillow>=13.1.0` su PyPI, aggiornamento requirements (pin compatibile), rerun `pip_audit` exit 0 e test/SBOM; oppure accettazione formale del rischio firmata dal proprietario (non soppressione) | Fix pubblicata installabile oppure accettazione formale; assente | **FAIL / aperto** |
| Security review indipendente e workflow CI condiviso | Delta review interna §10; workflow CI condiviso non modificato | Tree congelato, reviewer indipendente e owner CI che approvi il job Kraken | Review indipendente firmata e job CI Kraken eseguito; assenti | **blocked / da coordinare** |
| Packaging condiviso SK-14 | Richiesta precisa in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; 17 test statici read-only | Ownership del packaging assegnata e coordinamento con l'owner | Patch Compose S3 + RDP `cap_drop: ALL`, test statici, clean install/join e RDP live; assenti | **aperto** |
