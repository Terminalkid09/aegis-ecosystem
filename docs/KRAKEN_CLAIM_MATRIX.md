# Kraken 5.0 — matrice claim, implementazione, test ed evidenza (Fase K0)

Data: 2026-12-25. Branch: `feat/kraken`, commit base `532eda3`.
Ambito: solo prodotto Kraken. La matrice non certifica la GA: collega ogni
claim del piano operativo Kraken 5.0 (documento locale `docs/KRAKEN_5.0_ACTION_PLAN.md`, non tracciato sul branch) a
codice, test, evidenza, limite e stato. Stati ammessi: `verified` (prova locale
eseguita sul commit), `partial` (implementazione e test presenti, requisito GA
non chiuso), `not proven` (esiste solo documentazione o test simulato),
`blocked` (serve risorsa esterna o host non disponibile).

## 1. Baseline misurata (2026-12-25, Windows 11, Git Bash)

Interprete: `.venv315/Scripts/python.exe` (Python 3.15.2, pytest 9.2.0),
eseguito in `services/kraken` del worktree dedicato `../aegis-wt-kraken`,
senza stack Docker e senza toccare lo stack attivo `aegis-w3`/`aegis-gate`.

| Comando | Exit | Esito |
|---|---|---|
| `python -m pytest tests/unit -q --no-cov` | 0 | 192 passed, 2 skipped (26.28s); `test_source_ip_linux.py` skippato su Windows (Linux-only). Dopo K1: 206 passed, 2 skipped |
| `python -m pytest tests/integration -q --no-cov` | 0 | 52 passed (11.21s). Dopo K1: 55 passed. Dopo K2: 55 passed. Dopo K3 (telemetria): 55 passed |

I test usano SQLite temporaneo e Redis finto (`tests/conftest.py`). Non sono
prove di integrazione con PostgreSQL/Redis reali né prove browser.

## 2. Matrice claim → implementazione → test → evidenza

| Claim | Implementazione | Test presenti | Evidenza / prova | Limite aperto | Stato |
|---|---|---|---|---|---|
| Standalone e suite | `services/kraken/docker-compose.yml`, `packaging/server/{kraken,aegis-suite}/`, `packaging/server/aegis-suite/wire.sh`, `app/main.py` | `tests/integration/test_health.py`, `test_ui_mount.py`, `test_compose_exposure.py`; packaging fuori perimetro Kraken | baseline unit/integration sopra | Clean install/boot/join/upgrade da host pulito non eseguiti in questa fase; verificare separazione DB/lifecycle | `partial` |
| SSO e ruoli | `app/core/rbac.py`, `app/services/audit.py`, `app/api/v1/endpoints/{deps,auth,ops,events,reports,export,lab,containers,plugins,activation}.py`, migrazione `0008`, `docs/KRAKEN_RBAC.md` | `tests/unit/test_rbac.py`, `tests/integration/test_sso.py`, `test_auth_flow.py` | `pytest tests/unit`: 206 passed / 2 skipped; `pytest tests/integration`: 55 passed; migrazione 0008 upgrade/backfill/downgrade su SQLite temporaneo | K1 chiuso localmente; restano UI per nascosta azioni 403 (K5), prova Postgres/Redis reali e browser (Chrome assente); audit senza retention/tamper-proof | `partial` |
| Retention file analysis | `app/services/retention.py` (eventi, malware, `AnalysisJob`+oggetti, upload parziali, report), `object_store.py` (`usage_bytes` locale/S3), `report_pro.py` (`expires_at`), `ops.py` (`GET /ops/storage`, `expires_at`), UI `analysis`/`reports`, `docs/KRAKEN_RETENTION.md` | `tests/unit/test_retention.py`, `test_retention_job.py`, `test_retention_k2.py` (12 test) | `pytest tests/unit`: 218 passed / 2 skipped; `pytest tests/integration`: 55 passed; ciclo completo con audit `retention.*`, metriche e `/ops/storage` 200 viewer / 401 senza auth; S3 con client finto | K2 chiuso localmente su SQLite e storage locale; S3/MinIO reale, PostgreSQL, browser (Chrome assente) ed evidenza fisica SSD/CoW non provati; limite documentato in `docs/KRAKEN_RETENTION.md` | `partial` |
| Outbox Kraken→Aegis | `app/services/outbox.py`, `app/services/aegis_ingest.py`, tabella `outbox` | `tests/unit/test_outbox.py`, `test_aegis_ingest.py` | baseline unit 192 passed | Interop live con Brain, secret rotation, outage/replay/dedup reali non eseguiti qui; nessun claim exactly-once | `partial` |
| Sensor fidelity | `honeypot/sensors/`, `honeypot/runner.py` (supervisione listener + heartbeat), `honeypot/telemetry.py`, `app/api/v1/endpoints/sensors.py`, `GET /ops/sensors/telemetry`, `app/models/models.py` (`SensorTelemetry`), migrazione `0009`, `docs/KRAKEN_SENSOR_TELEMETRY.md` | `test_ftp_sensor.py`, `test_http_sensor.py`, `test_smb_rdp_sensors.py`, `test_smb_engine.py`, `test_runner_health.py`, `test_profiles_and_scenarios.py`, `test_rdp_log_shipper.py`, `test_source_ip_linux.py` (skip Windows), `test_sensor_telemetry_k3.py` (9 test) | `pytest tests/unit`: 226 passed / 2 skipped; `pytest tests/integration`: 55 passed; sensori reali HTTP/RDP/FTP su socket locali con telemetry; migrazione 0009 upgrade/downgrade; RDP end-to-end live non provato | K3 telemetria fatta (listener up/down+motivo, ingest ok/drop, latenza POST, stato stale/disabled, metriche, audit assente per scelta); restano RDP live, timeline high-interaction, redazione segreti, collegamento enrollment `sensor_key`, test SSH/Telnet/SMB telemetry e browser | `partial` |
| File analysis (triage statico) | `app/services/file_analysis.py`, `app/services/detonation.py`, `app/api/v1/endpoints/ops.py` | `tests/unit/test_file_analysis.py`, `test_analysis_engines.py` | baseline unit 192 passed | Bounded e senza esecuzione nei test; nessun claim antivirus; coverage/limiti/verdetto da esporre; K4 | `partial` |
| Sorgente C/C++ | `file_analysis.py` (parser statico) | verificare fixture C/C++ dedicata | nessun test C/C++ dedicato nel baseline | Percorso statico bounded per `.c/.h/.cpp/.hpp`, fixture calcolatrice/malformata/indicatori e stato/verdetto separati mancanti; K4 | `not proven` |
| CAPE sandbox | `app/services/detonation.py` (provider `cape`/`http`), `.env.example`, `docs/KRAKEN_DETONATION.md` | `tests/unit/test_detonation_cape.py`, `test_detonation_http_live.py` | Prova live documentata 2026-12-20 su VM Windows 11, campioni benigni | Non è prova di malware reale né isolamento production; host KVM/VM non disponibile per una nuova prova qui; resta opzionale/non disponibile senza risorse; K3b/K4 | `partial` / `blocked` (host) |
| Native lab | `app/services/lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, `app/api/v1/endpoints/lab.py`, `lab_topologies/` | `tests/unit/test_lab_wave7.py` (13 test) | baseline unit 192 passed; `docs/benchmarks/5.0/kraken-lab.md` (storico) | Lab locale bounded (loopback `127.77.0.x`, 1 run, 500 eventi, evidenza in memoria fino a stop); non è cyber-range multi-host; K4b | `partial` |
| Deception high-interaction | `honeypot/`, `rdp/` (xrdp+XFCE) | `test_smb_rdp_sensors.py`, `test_rdp_log_shipper.py` | baseline unit 192 passed | Timeline sessione/redazione segreti/isolation boundary non provati; nessun claim host reale; K3/K3b | `partial` |
| Dynamic analysis gestita | `app/services/detonation.py`, `app/services/file_analysis.py`, endpoint `analysis-capabilities` | `test_analysis_engines.py`, `test_detonation_cape.py` | baseline unit 192 passed | Wizard/preflight K3b e run CAPE reale non eseguiti; static resta disponibile, provider down non diventa `clean` | `partial` / `blocked` (VM) |
| Lab cyber-range multi-host | nessun backend multi-host; solo native lab locale | `test_lab_wave7.py` | nessuna prova multi-host | Topologia multi-host reale, isolamento/egress, ruoli/team, scoring/report, cleanup/restart e capacità non implementati/provati; K4b | `not proven` |
| Alert/evidence quality | UI/template Kraken, `/ops`, eventi e report | `test_report_pro_escaping.py`, `test_schema.py`, `test_ops_fleet.py` | baseline unit 192 passed; `docs/benchmarks/5.0/ui-audit.md` (storico) | Severità vs confidenza, fatti/inferenze/ignoto, link evidenze e provenance vanno chiusi e verificati; K5 | `partial` |
| UI analyst | `app/templates/*.html`, `app/static/js/*.js` | `tests/integration/test_ui_mount.py`, `test_api.py` | baseline integration 52 passed | Errori per pannello, tab/keyboard, grafici con equivalente testuale, stati down/403 e browser reali non verificati in questa fase; Chrome non presente; K5 | `partial` |
| Capacity | `docs/benchmarks/5.0/consumption.md`, `services/kraken/scripts/` | nessun benchmark Kraken-on nel baseline | idle ~172 MiB, lab ~444 MiB su laptop (storico) | Nessun benchmark throughput/latency/error/queue/storage Kraken-on; K7 | `not proven` |
| Backup/restore | script Kraken in `services/kraken/scripts/` e `packaging/server/kraken/` | nessun test restore Kraken-specifico nel baseline | nessuna prova | Backup DB/campioni/configurazione cifrato e restore drill non eseguiti; K6 | `not proven` |
| K8s/HA | chart Helm copre solo Aegis (fuori perimetro Kraken) | — | — | Kraken su Kubernetes/HA multi-host non incluso e non dichiarato; decisione dopo benchmark K7 | `blocked` / fuori scope |

## 3. Backlog deduplicato (per fase)

| ID | Fase | Outcome | Stato iniziale |
|---|---|---|---|
| K1-RBAC | K1 | Ruoli viewer/analyst/admin, matrice permessi, object authorization su job/report/campioni, test 403 | chiuso in K1 (2026-12-25) |
| K1-SSO | K1 | Assertion SSO monouso/aud/iss verificati, promozione admin governata e auditata, revoca sessione | chiuso in K1 (2026-12-25) |
| K2-RET | K2 | Retention 30/90 giorni e quota 5 GiB per `AnalysisJob`, storage locale/S3, `MALWARE_DIR`, audit e UI | chiuso in K2 (2026-12-25) |
| K3-SENS | K3 | Telemetria per protocollo con peer/sessione/provenance, errori/drop/lag visibili, RDP live se disponibile | parziale: telemetria runner/ingest e `/ops/sensors/telemetry` in K3 (2026-12-25); restano RDP live, timeline high-interaction e redazione segreti |
| K3b-VM | K3b | Preflight/provisioning runtime VM, limiti, reset/cleanup; altrimenti profilo `not available` | aperto/blocker risorse |
| K4-STATIC | K4 | Triage statico C/C++ leggibile e bounded, fixture calcolatrice/malformata/indicatori, stato/verdetto separati | aperto |
| K4-DYN | K4 | Provider dinamico dietro runtime K3b, hash/timeout/errori/cleanup, nessun fallback a `clean` | aperto/blocker VM |
| K4b-LAB | K4b | Cyber-range multi-host ripetibile, schema/API versionati, isolamento/egress, scoring/report/cleanup | aperto/blocker risorse |
| K5-UI | K5 | Errori per pannello, tab/keyboard, grafici accessibili, stati down/403, E2E build esatto | aperto |
| K6-PKG | K6 | Pacchetti separati, join guidato, backup/restore Kraken cifrato, runbook | aperto |
| K7-BENCH | K7 | Workload e benchmark Compose Kraken-on (idle, steady, burst, recovery), limiti e soglie | aperto |
| K8-CI | K8 | CI sul candidato, security review sul tree congelato, release gate | aperto |

## 4. Note di perimetro

- La fonte funzionale è il piano operativo Kraken 5.0
  (`docs/KRAKEN_5.0_ACTION_PLAN.md`); il piano Aegis è usato solo per il
  protocollo di coordinamento (§3).
- Nessun test mutativo sullo stack condiviso `aegis-w3` o sul soak
  `aegis-gate`; per prove Docker si usano progetto, reti, volumi e porte
  dedicati.
- Le misure storiche (`consumption.md`, `KRAKEN_LAB.md`, `KRAKEN_DETONATION.md`)
  sono contesto, non pass sul candidato.
