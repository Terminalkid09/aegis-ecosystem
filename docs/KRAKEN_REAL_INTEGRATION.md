# Kraken 5.0 — prove reali di integrazione, browser e pulizia Docker

Data: 2026-12-25. Branch `feat/kraken`. Tutte le prove usano immagini Docker
locali o scaricate per la prova (`postgres:16-alpine`, `redis:7-alpine`,
`elestio/minio:latest`), un nome progetto con token casuale (`kraken-k2it-*`,
`kraken-k6drill-*`, `kraken-bench-*`, `kraken-k5ui-*`, `kraken-s3it-*`),
rete/volume/container etichettati `kraken.test=<token>`, porte host solo
`127.0.0.1` effimere. Lo stack condiviso (`aegis-w3`,
`aegis-gate`, UI/Brain/Kraken attivi) è solo elencato prima/dopo per provare
che non è cambiato. Ogni script rimuove solo le proprie risorse e verifica
che non restino container, volumi o reti etichettati.

## 1. K2/K3 backend con PostgreSQL 16 e Redis 7 reali

Comando (da `services/kraken`):
`python scripts/k2_real_integration.py`.

Evidenza (run finale, exit 0):

- risorse create: rete `kraken-k2it-7aeb3ab2-net`, container
  `kraken-k2it-7aeb3ab2-pg` (porta host 52357) e
  `kraken-k2it-7aeb3ab2-redis` (porta host 52360);
- migrazioni Alembic reali 0001→head (`0009`) in 0,723 s, 15 tabelle,
  `sensor_telemetry` presente;
- rollback reale 0009→0008→0009 in 0,275 s, `sensor_telemetry` assente in
  0008 e di nuovo presente a 0009;
- retention K2 su Postgres reale: job scaduto `k2-pg-expired` cancellato con
  oggetto verificato (14 byte), job recente `k2-pg-fresh` conservato, 1 riga
  audit `retention.analysis_job.delete`;
- Redis reale: `PING` ok, blacklist con TTL 30 s, refresh monouso (secondo
  uso rifiutato), refresh rifiutato se il `jti` è in blacklist, SSO assertion
  monouso con TTL 30 s;
- pulizia: `leftovers` vuoto; stack condiviso 20 container prima e 20 dopo
  (`unchanged=true`).

Limite residuo di questa prova: MinIO/S3 reale non è coperto qui; la prova
dedicata è nella sezione 1b. Lo stack condiviso di questa esecuzione era di 20
container prima e 20 dopo; esecuzioni successive hanno rilevato 26 container
attivi prima/dopo (invariati, non toccati).

## 1b. K2 S3/MinIO reale con MinIO isolato e failure isolation

Comando: `python scripts/k2_s3_real_integration.py`.
Prerequisito: `docker pull elestio/minio:latest` (immagine community Docker Hub
con binary MinIO `RELEASE.2025-09-07T16-13-09Z`, digest immagine
`sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`).
Le immagini ufficiali `minio/minio` e `quay.io/minio/minio` non sono
scaricabili in questo ambiente (repository non trovata/401); `elestio/minio`
è usata solo come dipendenza di test isolata.

Evidenza (exit 0):

- risorse create: rete `kraken-s3it-627f291f-net`, container
  `kraken-s3it-627f291f-pg` (porta 32461), `-redis` (32464), `-minio` (32466);
- migrazioni Alembic 0001→0009 su PostgreSQL 16 reale, API uvicorn avviata in
  3,43 s;
- upload `calculator.cpp` (172 byte, SHA-256
  `17dc5b7789b76ea08921cf23f01ab5ec6bda1268b37943abd5fadf87699cbebe`) con
  `OBJECT_STORE_BACKEND=s3`: oggetto creato in MinIO con chiave
  `kraken-samples/<job>/<sha>`; l'analisi lo scarica da MinIO, completa con
  `file_type=source_cpp`, `status=complete`,
  `verdict=no_indicators_in_declared_checks`; `GET /api/v1/ops/storage`
  riporta `backend=s3`, `used_bytes=172`, nessun errore;
- DELETE verificato via API: `verified=true`, oggetto assente in MinIO
  (`HeadObject` 404), job `deleted`, 1 audit `analysis_job.delete`;
- retention su S3 reale: job fresco conservato, job con `created_at` a 120
  giorni rimosso (job + oggetto) con `deleted_objects=1`, `deleted_bytes=172`,
  oggetto assente e 1 audit `retention.analysis_job.delete`;
- failure isolation con MinIO fermato: upload risponde 503
  `Object storage unavailable` in 6,29 s; `GET /api/v1/ops/storage` risponde
  200 con `used_bytes=null` ed errore S3 in 6,24 s; health 200, campaigns 200,
  lista job 200, lettura job 200, ingest evento 201, lista eventi 200;
- pulizia: `leftovers` vuoto; stack condiviso 26 container prima e 26 dopo
  (`unchanged=true`).

## 2. K6 backup/restore drill cifrato su PostgreSQL reale

Comando: `python scripts/k6_backup_restore_drill.py`.

Evidenza (exit 0):

- container isolato `kraken-k6drill-7503eaa8-pg` (`postgres:16-alpine`),
  rete `kraken-k6drill-7503eaa8-net`;
- backup `scripts/backup.sh` verso DB reale con `BACKUP_DB_CONTAINER`
  (pg_dump dentro il container) e GPG AES256: 8,806 s; tre archivi cifrati:
  DB (4.245 byte), configurazione (394 byte), storage campioni esterno
  (269 byte), più file `.sha256`; nessun marker in chiaro (SQL, contenuto
  malware/oggetto, passphrase, `SECRET_KEY`) nei `.gpg`; checksum verificati;
- distruzione di file locali e stato DB simulata; `scripts/restore.sh --yes`
  con `--files` per configurazione e storage: 6,32 s;
- verifica post-restore: conteggi identici prima/dopo (`users=1`,
  `attack_events=1`, `attack_commands=1`, `analysis_jobs=1`), schema `0009`,
  query health `SELECT 1` ok, comando ripristinato `id`, SHA-256 di malware e
  oggetto ripristinati ok, `.env` e report ripristinati ok;
- RTO misurato dal drill: 6,32 s (ambiente locale disposable). RPO: non
  misurato — dipende dalla schedulazione dell'operatore; nessuno scheduler di
  backup è incluso;
- pulizia: `leftovers` vuoto, `unchanged=true`.

Dettagli operativi in `docs/KRAKEN_BACKUP_RESTORE.md`.

## 3. K7 benchmark Kraken-on

Comando: `python scripts/benchmark_kraken.py`. Risultati e limiti in
`docs/KRAKEN_BENCHMARK.md`. In sintesi (commit `4516fd2`): steady 39,95 rps
con 0 errori e p95 147,31 ms; burst 120 richieste con 0 errori; recovery
19,93 rps p95 64,67 ms; 3 SSH + 5 HTTP reali in DB con telemetria 200; 4 job
di analisi C++ completati con triage atteso; cleanup pulito.

## 4. K5 browser smoke reale su Kraken standalone

Comando: `python scripts/k5_browser_smoke.py` (usa Microsoft Edge headless
tramite il Playwright già presente nel workspace, senza modificarlo).

- Edge 159.0.4402.78, Node exit 0, `console_errors=[]`, `page_errors=[]`;
- dashboard: statistiche caricate, nessun banner errore, tabelle testuali
  accessibili per i tre grafici (attacks over time, top countries, sensor
  distribution), `aria-label` sui canvas;
- events: dialog Timeline con `Ordering`, `Source: sensor`, token mascherato
  `API_TOKEN=***`, password non in chiaro, `password present: yes`, nessun
  segreto `smoke-secret-value`/`smoke-password` nel DOM;
- analysis: upload reale `calculator.cpp`, dialog report con `Analysis
  status`, `File type source_cpp`, `complete`, `Coverage and checks`,
  `No indicator in the declared static checks.`, nessuna parola `clean`,
  verdetto esplicito `no_indicators_in_declared_checks`;
- operations: tab Sensors, pannello `Sensor runner telemetry` risolto
  (`0 NODES`, nessun loading infinito);
- viewer: UI caricata, upload analysis e timeline rispondono 403 (viewer ha
  solo `ops:read`), la pagina analysis mostra errore di permesso;
- screenshot prodotti e ispezionati automaticamente (dimensione > 0):
  dashboard, timeline, report, operations sensors;
- pulizia: `leftovers` vuoto, stack condiviso 20 container prima/dopo.

Limiti K5: non eseguiti E2E su suite Aegis+Kraken, SSO reale nel browser,
failure isolation dei due microservizi, navigazione da cockpit Aegis, test
screen reader con tecnologia assistiva reale e tastiera completa su ogni
pagina. Il browser smoke copre Kraken standalone; questi gate restano aperti
e richiedono lo stack suite, che non va modificato in questa sede.

## 5. Stato Docker e risorse rimosse

- Immagini usate: `postgres:16-alpine`, `redis:7-alpine` (locali) e
  `elestio/minio:latest` (scaricata per la prova S3; rimossa a fine lavoro,
  quindi per rieseguire lo script serve `docker pull elestio/minio:latest`).
- Risorse create e rimosse per ogni script: container, volumi dati Postgres e
  MinIO, rete dedicata, directory temporanea locale.
- Verifica finale: `docker ps -a`, `docker network ls`, `docker volume ls`
  filtrati per `label=kraken.test` e per prefissi `kraken-k2it`,
  `kraken-k6drill`, `kraken-bench`, `kraken-k5ui`, `kraken-s3it` non
  mostrano residui.
- Non sono stati fermati, riavviati o alterati container dello stack attivo.
