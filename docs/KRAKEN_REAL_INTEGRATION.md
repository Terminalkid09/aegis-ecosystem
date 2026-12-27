# Kraken 5.0 — prove reali di integrazione, browser e pulizia Docker

Data: 2026-12-26 (sezioni storiche datate 2026-12-25). Branch `feat/kraken`. Tutte le prove usano immagini Docker
locali o scaricate per la prova (`postgres:16-alpine`, `redis:7-alpine`,
`elestio/minio:latest`, `ubuntu:24.04`), un nome progetto con token casuale
(`kraken-k2it-*`, `kraken-k6drill-*`, `kraken-bench-*`, `kraken-k5ui-*`,
`kraken-s3it-*`, `kraken-rdpit-*`),
rete/volume/container etichettati `kraken.test=<token>`, porte host solo
`127.0.0.1` effimere. Lo stack condiviso (`aegis-w3`,
`aegis-gate`, UI/Brain/Kraken attivi) è elencato prima/dopo per registrare
l'evidenza; dal commit `3a42220` le variazioni esterne sono registrate in
`added_outside`/`removed_outside` e non fanno fallire i probe. Ogni script
rimuove solo le proprie risorse e verifica `leftovers`, `own_running` e (per
RDP) `images_removed`: il cleanup è pulito solo se non resta nulla di proprio.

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

Rerun 2026-12-26 sul codice `52698c3` (exit 0): risorse
`kraken-k2it-1930d3ee-net/pg/redis` (porte host 24696/24699), migrazioni
0001→0009 in 0,915 s (15 tabelle, `sensor_telemetry` presente), rollback
0009→0008→0009 in 0,141 s, retention Postgres reale con job
`k2-pg-expired` rimosso (1 oggetto, 14 byte, 1 audit) e `k2-pg-fresh`
conservato, Redis reale (PING, blacklist TTL 30 s, refresh/SSO monouso),
`cleanup.clean=true`, `shared_stack` 22→22 (`unchanged=true`).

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
- rerun audit 2026-12-25 dopo il fix `69e7edf` (rimozione file temporaneo
  S3): exit 0, risorse `kraken-s3it-e7d0a60a-net/pg/redis/minio` (porte host
  37854/37855/37856), MinIO `elestio/minio:latest` digest
  `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`,
  API avviata in 3,963 s; upload/analisi, delete verificato, retention e
  failure isolation con MinIO fermo verificati; `cleanup.leftovers` vuoto,
  `own_running` vuoto, `clean=true`; stack condiviso 22→22. Il file temporaneo
  locale post-upload S3 è coperto dal test unitario
  `test_s3_upload_cleans_local_temp_file`.
- rerun post-fix 2026-12-25 dopo `0454115`/`a148853` (multipart post-auth,
  executor bounded, update condizionali): exit 0, risorse
  `kraken-s3it-c7a4e95d-net/pg/redis/minio` (porte host 2354/2357/2358),
  MinIO digest
  `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`,
  API avviata in 4,782 s; upload `calculator.cpp` 172 B via multipart,
  analisi `complete`/`no_indicators_in_declared_checks`, delete verificato
  (`HeadObject` 404, audit), retention ha rimosso job
  `analysis-327e1761b1eb` e oggetto 172 B con audit conservando il job
  fresco; con MinIO fermato upload 503 in 6,225 s e `/ops/storage` 200 con
  `used_bytes=null`, health/ingest 200/201; `cleanup.leftovers` vuoto,
  `own_running` vuoto, `clean=true`, `shared_stack` 24→24 (`unchanged=true`).
  L'immagine `elestio/minio:latest` è stata rimossa dopo il probe.
- rerun finale 2026-12-26 sul codice `52698c3` (exit 0): risorse
  `kraken-s3it-a3923769-net/pg/redis/minio` (porte host 24717/24718/24721),
  MinIO digest
  `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`,
  API avviata in 3,926 s; upload `calculator.cpp` 172 B con
  `OBJECT_STORE_BACKEND=s3`: oggetto in MinIO, analisi
  `source_cpp`/`complete`/`no_indicators_in_declared_checks`, delete
  verificato (`HeadObject` 404, audit), retention ha rimosso
  `analysis-1140b2809e6b` e l'oggetto da 172 B conservando il job fresco;
  con MinIO fermato upload 503 in 6,183 s, `/ops/storage` 200 con
  `used_bytes=null` in 6,229 s, health/campaigns/jobs/ingest 200/200/200/201;
  `cleanup.leftovers` e `own_running` vuoti, `clean=true`, `shared_stack`
  22→22 (`unchanged=true`). L'immagine MinIO è stata rimossa dopo le prove.

## 2. K6 backup/restore drill cifrato su PostgreSQL e MinIO reali

Comando: `python scripts/k6_backup_restore_drill.py`.
Prerequisito: `docker pull elestio/minio:latest` (stessa immagine/digest della
sezione 1b).

Evidenza del run cross-host esteso 2026-12-26 sui codici `a2ab8a7` + `91feab6`
(exit 0, stato/RPO + failure-mode):

- risorse: **stack sorgente A** rete `kraken-k6drill-672ead88-net`,
  `kraken-k6drill-672ead88-pg` (porta host 43723),
  `kraken-k6drill-672ead88-minio` (porta host 43724); **stack destinazione
  B** rete `kraken-k6drill-55468945-net`, `kraken-k6drill-55468945-pg` (porta
  host 43758), `kraken-k6drill-55468945-minio` (porta host 43760); credenziali
  DB e MinIO differenti; bucket destinazione verificato vuoto prima del
  restore;
- backup: 25,195 s; quattro archivi cifrati DB 4.305 byte, config 394 byte,
  storage locale 271 byte, S3 564 byte, più sidecar `.sha256` con solo il
  basename; nessun marker in chiaro e `secrets_in_logs=false`; stato/RPO
  verificato con `backup_status.py check --verify-content` → `state=ok`,
  `alert=false`, `rpo_target_seconds=86400`, `rpo_exceeded=false`,
  `checksums_verified=true`, copertura DB/config/storage/S3
  (`storage_local.mode=archive_and_in_config`, `s3.mode=included`);
- trasferimento e distruzione: 4 `.gpg` + 4 `.sha256` copiati in
  `transferred-backups`, passphrase a parte in file `0400`; stack A distrutto
  prima del restore con `leftovers` vuoto; restore su B: 13,756 s, conteggi
  identici 1/1/1/2, schema 0009, health, `id`, SHA-256 malware/oggetto/config,
  oggetto S3 27 B con stessa chiave/SHA/HeadObject e riga DB;
- failure-mode reali su stack B (prima dello stato finale): checksum mismatch
  → exit 1 con righe/schema preservati; container DB mancante → exit 1 con
  righe/schema preservati; SQL invalido con tabella parziale → exit 1,
  tabella assente e rollback `--single-transaction` con righe/schema
  preservati; S3 endpoint errato → exit 1, 0 oggetti caricati, poi retry con
  endpoint corretto → exit 0 e oggetto S3 corretto con riga/schema
  preservati; `secrets_in_logs=false` in tutti i casi;
- RTO misurato: 13,756 s (secondo stack isolato, dataset minimo). RPO:
  `rpo_target_seconds=86400`, `rpo_definition.measured=false`,
  `rpo_definition.observable_backup_status=true`, `rpo_seconds=null`: età e
  stato osservabili ma RPO produttivo nel tempo non misurato, nessun
  trasporto email/pager;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`, stack
  condiviso 20→20 (`unchanged=true`), directory temporanee rimosse, immagine
  MinIO rimossa dopo il run;
- limite: secondo stack sullo stesso demone Docker, non un host fisico
  separato; DB/file/S3 non atomici tra loro; volumi grandi, versioning/
  object lock e interruzione a metà upload S3 non provati.

Evidenza storica del run cross-host 2026-12-26 sui codici `c44e0d7` + `981f021` (exit 0):

- risorse: **stack sorgente A** rete `kraken-k6drill-79deccdf-net`,
  `kraken-k6drill-79deccdf-pg` (porta host 55549),
  `kraken-k6drill-79deccdf-minio` (porta host 55550); **stack destinazione
  B** rete `kraken-k6drill-1d942531-net`, `kraken-k6drill-1d942531-pg` (porta
  host 55888), `kraken-k6drill-1d942531-minio` (porta host 55891); credenziali
  DB e MinIO differenti; bucket destinazione verificato vuoto prima del
  restore;
- fixture su A: DB con 2 `analysis_jobs` (file locale + oggetto S3), file
  config/storage, oggetto S3 `kraken-samples/k6-s3-job/dddd...` da 27 byte;
- backup: 16,635 s; quattro archivi cifrati DB 4.303 byte, config 393 byte,
  storage locale 270 byte, S3 564 byte, più sidecar `.sha256` con **solo il
  basename** (verificato portabile); nessun marker in chiaro (SQL, contenuti,
  oggetto S3, passphrase, `SECRET_KEY`, password DB/MinIO); checksum ok;
  `secrets_in_logs=false`;
- trasferimento e distruzione: solo 4 `.gpg` + 4 `.sha256` copiati in
  `transferred-backups`; passphrase copiata a parte in file `0400` separato;
  **prima del restore** stack A distrutto (container, volumi, network) e
  directory locali rimosse (`leftovers` A vuoto);
- restore su B: 15,293 s; conteggi identici (`users=1`, `attack_events=1`,
  `attack_commands=1`, `analysis_jobs=2`), schema `0009`, health query ok,
  comando `id`, SHA-256 malware/oggetto locale/config ok; oggetto S3
  ripristinato (27 byte, SHA-256 uguale, `HeadObject` 27, 1 solo oggetto nel
  prefisso) e riga `analysis_jobs` con `storage_path` S3 ripristinata;
- verifica fail-closed del checksum portabile (fix `981f021`): archivio
  corrotto con file omonimo valido nella CWD → `archive.gpg: FAILED` ed exit
  non-zero; archivio valido verificato dalla directory → `archive.gpg: OK`
  (exit 0);
- RTO misurato: 15,293 s (secondo stack isolato, dataset minimo). RPO:
  `rpo_target_seconds=86400` (schedule giornaliero 02:00 in
  `Dockerfile.backup`), `rpo_seconds=null`, `rpo_definition.measured=false`;
  il drill non misura l'RPO; nessun alert automatico sui fallimenti;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`, stack
  condiviso 20→20 (`unchanged=true`); immagine MinIO
  `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`
  rimossa dopo il run e directory temporanee rimosse;
- limite della prova: il secondo stack è sullo stesso demone Docker, non un
  secondo host fisico; non è un RTO/RPO di produzione.

Evidenza del run same-stack precedente 2026-12-26 sul codice `52698c3` (exit 0):

- risorse: rete `kraken-k6drill-b773857c-net`, container
  `kraken-k6drill-b773857c-pg` (PostgreSQL 16) e `kraken-k6drill-b773857c-minio`
  (porta host 24866, `elestio/minio:latest` digest
  `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`);
- fixture: DB con 2 `analysis_jobs` (file locale + oggetto S3), file
  config/storage, oggetto S3 `kraken-samples/k6-s3-job/dddd...` da 27 byte nel
  bucket `kraken-samples`;
- backup `scripts/backup.sh` con GPG AES256: 14,753 s; quattro archivi cifrati:
  DB 4.298 byte, config 395 byte, storage locale 269 byte, S3 565 byte
  (`kraken_s3_<ts>.tar.gz.gpg`), più `.sha256`; nessun marker in chiaro (SQL,
  contenuti malware/oggetto locale/oggetto S3, passphrase, `SECRET_KEY`,
  password MinIO) nei `.gpg`; checksum verificati;
- distruzione: righe DB cancellate, file locali rimossi, oggetto S3 eliminato
  e bucket verificato vuoto; `scripts/restore.sh --yes` con `--files` per
  configurazione, storage e archivio S3: 11,036 s;
- verifica post-restore: conteggi identici (`users=1`, `attack_events=1`,
  `attack_commands=1`, `analysis_jobs=2`), schema `0009`, health query ok,
  comando `id`, SHA-256 malware/oggetto locale/config ok; oggetto S3
  ripristinato (27 byte, SHA-256 uguale, `HeadObject` 27, 1 solo oggetto nel
  prefisso) e riga `analysis_jobs` con `storage_path` S3 ripristinata;
- RTO misurato dal drill: 11,036 s (disposable locale). RPO: non misurato,
  dipende dalla schedulazione dell'operatore;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`, stack
  condiviso 22→22 (`unchanged=true`);
- run precedente 2026-12-26 (`kraken-k6drill-13ed8f4a-*`): 14,991 s backup,
  10,091 s restore, stessi conteggi/oggetti; conservato come storico;
- verifica immagine backup: `docker build -f Dockerfile.backup` ok, container
  effimero con `python3 -c "import boto3"` → 1.28.12 e helper eseguibile;
  immagine di prova rimossa.

Evidenza storica del drill locale 2026-12-25 (solo PostgreSQL, exit 0):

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
  misurato; il run storico non usava uno scheduler esterno. `Dockerfile.backup`
  include il cron giornaliero 02:00 (target RPO ≤24 h con run riuscito; vedi
  `docs/KRAKEN_BACKUP_RESTORE.md` §RPO e schedulazione);
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true` (evidenza
  del run storico; il campo `own_running` è stato aggiunto da `3a42220`).

Dettagli operativi in `docs/KRAKEN_BACKUP_RESTORE.md`.

## 3. K7 benchmark Kraken-on

Comando: `python scripts/benchmark_kraken.py`. Risultati e limiti in
`docs/KRAKEN_BENCHMARK.md`. Run corrente post-fix (commit `f1da2eb`): idle
p95 8,25 ms/RSS 139,30 MB; steady 39,90 rps con 0 errori e p95 148,11 ms;
burst 120 richieste con 0 errori; recovery 19,90 rps 0 errori e p95
113,28 ms; 3 SSH + 5 HTTP reali in DB con telemetria 200 e drop 0; 4/4 job
di analisi C++ sequenziali e 4/4 upload concorrenti con
`FILE_ANALYSIS_MAX_CONCURRENT=2` (wall 0,285 s, 0 errori) completati con
triage atteso; cleanup pulito, `shared_stack` 24→24. Run precedente
`4516fd2`: steady 39,95 rps/p95 147,31 ms, 4/4 job, cleanup pulito.

## 4. K5 browser smoke reale su Kraken standalone

Comando: `python scripts/k5_browser_smoke.py` (usa Microsoft Edge headless
tramite il Playwright già presente nel workspace, senza modificarlo).
Evidenza del run sul commit `871acab`: exit 0, 10 check verdi,
`console_errors=[]`, `page_errors=[]`, `waitForTimeout` rimosso dallo smoke.

Rerun 2026-12-26 sul codice `52698c3`: exit 0, 10 check verdi,
`console_errors=[]`, `page_errors=[]`; risorse
`kraken-k5ui-4e34c952-net/pg/redis`, API avviata in 4,789 s, report C++ con
`VERDICT NO_INDICATORS_IN_DECLARED_CHECKS`, `analysis_status=complete`,
file type `source_cpp`, coverage/struttura/unknowns e nessuna parola `clean`;
screenshot dashboard 70.193 B, timeline 71.172 B, report 94.696 B, operations
58.399 B; `cleanup.clean=true`, `shared_stack` 22→22.

- Edge 159.0.4402.78, Node exit 0;
- dashboard: statistiche caricate, nessun banner errore, tabelle testuali
  accessibili per i tre grafici (attacks over time, top countries, sensor
  distribution), `aria-label` sui canvas;
- events: dialog Timeline con `Ordering`, `Source: sensor`, token mascherato
  `API_TOKEN=***`, password non in chiaro, `password present: yes`, nessun
  segreto `smoke-secret-value`/`smoke-password` nel DOM; Escape chiude il
  dialog e riporta il focus al trigger;
- analysis: upload reale `calculator.cpp`, dialog report con `Analysis
  status`, `File type source_cpp`, `complete`, `Coverage and checks`,
  `No indicator in the declared static checks.`, nessuna parola `clean`,
  verdetto esplicito `no_indicators_in_declared_checks`; Escape chiude il
  dialog e riporta il focus;
- operations: tab con `role=tablist/tab/tabpanel`, `aria-selected`,
  `aria-controls`; spostamento da tastiera ArrowLeft/ArrowRight/Home/End con
  focus sul tab attivo; pannello `Sensor runner telemetry` risolto
  (`0 NODES`, nessun loading infinito);
- skip link: visibile da tastiera, salta a `#main-content` e porta il focus
  su `<main tabindex="-1">`;
- viewer: UI caricata, upload analysis e timeline rispondono 403 (viewer ha
  solo `ops:read`), la pagina analysis mostra `Insufficient permissions.`;
- screenshot prodotti e ispezionati automaticamente (dimensione > 0):
  dashboard, timeline, report, operations sensors;
- pulizia: `leftovers` vuoto, `own_running` vuoto, stack condiviso 26
  container prima/dopo (`unchanged=true` nel run storico).

Test unitari statici UI: `tests/unit/test_ui_k5.py` 7 passed.

Limiti K5: non eseguiti E2E su suite Aegis+Kraken, SSO reale nel browser,
failure isolation dei due microservizi, navigazione da cockpit Aegis e test
con screen reader reale. La tastiera è verificata su tab operations, Escape
nei dialog e skip link, non su ogni singolo controllo. Il browser smoke copre
Kraken standalone; questi gate restano aperti e richiedono lo stack suite,
che non va modificato in questa sede.

## 4b. K3 RDP live reale con xrdp, FreeRDP3 e API Kraken

Comando: `python scripts/k3_rdp_live_probe.py` (da `services/kraken`).
Prerequisiti: `docker image inspect aegis-kraken:local`, `docker pull
ubuntu:24.04`, rete per costruire le immagini effimere RDP/client.

- risorse: rete `kraken-rdpit-58cf88dc-net`, Postgres/Redis isolati, API
  `kraken-rdpit-58cf88dc-api` (immagine `aegis-kraken:local` con worktree
  montato read-only e `design-tokens.json`), RDP
  `kraken-rdpit-58cf88dc-rdp`; migrazioni 0001→0009; API health in 3,606 s;
- immagine RDP ricostruita dal `rdp/Dockerfile` corrente (include `xorgxrdp`,
  `dbus` e `rdp/log_shipper.py` aggiornato): l'immagine precedente senza
  `xorgxrdp` falliva l'avvio di Xorg e non riconosceva le righe reali di
  `xrdp-sesman` (`AUTHFAIL: user=... ip=...`, `++ created session (access
  granted)`); il fix è nel commit `4a82b62`, con 2 test parser aggiunti;
- client reale `xfreerdp3` in container Ubuntu 24.04 effimero con Xvfb:
  un tentativo con password errata e uno con account decoy `administrator`
  corretto, `/cert:ignore /size:800x600`;
- log `xrdp-sesman` reali: `created session (access granted): username
  administrator, ip ::ffff:172.22.0.6:48910` e `Session started successfully
  for user administrator on display 10`; nessun `Error calling exec`;
- eventi in DB e API: 5 righe `sensor_type=rdp` (connessioni + `RDP
  authentication failed` + `RDP session success`), username `administrator`,
  IP sorgente `::ffff:172.22.0.6`, `session_id` sintetici; `password` assente
  e nessun valore di password negli eventi salvati; `GET /api/v1/events/?sensor_type=rdp`
  con admin restituisce 5 voci;
- pulizia: `leftovers` vuoto; stack condiviso 22 container prima e 22 dopo
  (`unchanged=true`); immagini temporanee RDP/client rimosse dallo script;
- rerun audit 2026-12-25 dopo i fix `cc32238` (esito credenziale persistito)
  e `3a42220` (cleanup immagini): exit 0, risorse
  `kraken-rdpit-27a7caa6-net/pg/redis/api/rdp`, API avviata in 3,621 s,
  `kraken-rdpit-27a7caa6-rdp` e `-client` rimosse; 5 eventi RDP in DB/API,
  `RDP authentication failed` + `RDP session success`, username
  `administrator`, IP `::ffff:172.19.0.6`, `credential_success=true`
  verificato dal probe, `password_values_in_stored_rows=false`, API read 5,
  `images_removed=true`, `own_running` vuoto, `clean=true`, stack condiviso
  20→20; `Session started successfully ... display 10`;
- limite: la sessione X parte e il client resta connesso fino al timeout di
  prova; non è stata fatta una revisione visiva del desktop XFCE né una prova
  di isolamento su host KVM/VM dedicato.

## 4c. Smoke lifecycle Compose standalone (2026-12-27)

Comando: `python scripts/k2_compose_lifecycle.py` (da `services/kraken`).

- perimetro: compose dev `services/kraken/docker-compose.yml` con override
  temporaneo; non prova il pacchetto `.deb`/`.msi`, un upgrade di versione, il
  join Aegis-first→Kraken né backup/restore/S3/RDP. Il mount read-only di
  `frontend/src/lib/design-tokens.json` su `/app/design-tokens.json` con
  `DESIGN_TOKENS_PATH` è stato aggiunto in `bb93df2` perché l'avvio del
  container API falliva senza il file richiesto a import-time;
- setup: progetto `kraken-compose-19c1016d`, container `…-app/-db/-redis/-broker`,
  porta API loopback `127.0.0.1:14071`, rete/volume project-scoped, directory
  dati app/broker temporanee; credenziali dummy casuali per DB/Redis/SECRET/
  broker; immagini base locali preesistenti (`python:3.11-slim-bookworm`,
  `postgres:15-alpine`, `redis:7-alpine`) e build di API/broker dal worktree;
  stack live `127.0.0.1:13000` non toccato;
- evidenza (exit 0): build 7,243 s (cache layer base), health 3,723 s,
  migrazione `alembic_version=0009`, setup admin con token monouso, upload
  C++ job `analysis-f8b1329db7a4` → `status=completed`,
  `analysis_status=complete`, `verdict=no_indicators_in_declared_checks`
  (mai `clean`), `file_type=source_cpp`, engine `kraken-static` `k4.1-lexical`,
  SHA-256 completo corrispondente, `summary` presente, riga audit
  `analysis_job.create` e `GET /api/v1/ops/storage` HTTP 200;
- recreate/upgrade-like: `docker compose up -d --force-recreate --no-deps
  kraken_app` (solo container API, DB/volumi preservati) → health in 2,177 s,
  login admin riuscito, job/report con stesso SHA ancora leggibile,
  `alembic_version=0009` (migrazione all'avvio idempotente);
- cleanup: `docker compose down -v --remove-orphans --rmi local` più verifica
  forzata; `leftovers` container/volumi/reti/immagini vuoti, `own_running`
  vuoto, `clean=true`, directory temporanea rimossa; stack condiviso 23→24
  per variazioni esterne (`brain-gate-pg-20261227` e
  `brain-gate-redis-20261227` aggiunti, `xenodochial_kirch` rimosso) non
  attribuibili a questo script; nessun container condiviso modificato.
- limiti: smoke su singolo host Windows/Docker Desktop, build con cache,
  recreate non è un upgrade di versione né un rollback; nessuna prova di
  pacchetto, join/SSO, browser/screen reader, VM, S3/RDP, restore/backup o
  carico.

## 5. Stato Docker e risorse rimosse

- Immagini usate: `postgres:16-alpine`, `redis:7-alpine` e `ubuntu:24.04`
  (base delle immagini effimere RDP/client), più `elestio/minio:latest`
  (scaricata per le prove S3 e K6 del 2026-12-26). `elestio/minio:latest` è
  stata rimossa dopo il run cross-host K6 esteso del 2026-12-26 (verificato:
  nessuna immagine MinIO residua) e anche dopo i run precedenti; l'immagine di
  prova `kraken-backup-smoke:test` (build `Dockerfile.backup`) è stata rimossa
  subito dopo il controllo `python3 -c "import boto3"` (1.28.12), helper
  `object_store_backup.py` e `backup_status.py` eseguibili;
  `ubuntu:24.04` è stata rimossa a fine rerun audit; le immagini temporanee di build/prova
  (`kraken-rdp-fixed:probe`, `kraken-rdpit-<token>-rdp`,
  `kraken-rdpit-<token>-client`) sono rimosse dagli script e verificate con
  `images_removed=true`. Per rieseguire gli script servono i `docker pull`/
  build indicati nei prerequisiti.
- Risorse create e rimosse per ogni script: container, volumi dati Postgres e
  MinIO, rete dedicata, directory temporanea locale.
- Verifica finale: `docker ps -a`, `docker network ls`, `docker volume ls`
  filtrati per `label=kraken.test` e per prefissi `kraken-k2it`,
  `kraken-k6drill`, `kraken-bench`, `kraken-k5ui`, `kraken-s3it`,
  `kraken-rdpit` non mostrano residui. Dopo i rerun audit sono state rimosse
  anche `ubuntu:24.04` ed `elestio/minio:latest`, scaricate solo per le prove;
  restano solo le immagini base preesistenti (`aegis-kraken:local`,
  `aegis-kraken-rdp:local`, `postgres:16-alpine`, `redis:7-alpine`).
- Non sono stati fermati, riavviati o alterati container dello stack attivo.
  I conteggi dello stack condiviso sono variati tra run (20, 26, 22) per
  attività esterne; gli script registrano prima/dopo e rimuovono solo le
  proprie risorse etichettate.
- Smoke Compose 2026-12-27 (`kraken-compose-19c1016d`): container, rete,
  volume Postgres, immagini API/broker buildate e directory temporanee
  rimossi; `leftovers`/`own_running` vuoti, `clean=true`; nessuna risorsa
  MinIO/VM coinvolta.
