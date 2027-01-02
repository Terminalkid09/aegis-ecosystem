# Kraken 5.0 — runbook operativo (K6)

Procedure brevi per operazioni Kraken. Stato e limiti aggiornati al
2026-12-29 (worktree `5.0/par-kraken-analysis`, base `7383012`). Per
backup/restore dettagliato vedi `docs/KRAKEN_BACKUP_RESTORE.md`.

## Capacità e workload tier Kraken

Le soglie sono di Kraken e valgono solo per il profilo single-node misurato
(`docs/KRAKEN_BENCHMARK.md`), non per Aegis:

- **T0 idle/smoke**: health p95 < 50 ms, 0 errori, RSS API < 300 MB;
  misurato p95 8,25 ms, RSS 139,30 MB (run `f1da2eb`).
- **T1 community/piccolo team single-node**: steady 20–40 eventi/s per 8 s
  con 0 errori e p95 < 500 ms; burst ≥100 richieste con concorrenza 40 e 0
  errori; recovery 20 eventi/s con 0 errori e p95 < 200 ms; sensori SSH/HTTP
  reali con drop 0, 4 job di analisi C++ e 4 upload concorrenti con limite 2;
  misurato 39,90 rps/p95 148,11 ms, 0 errori, 4/4 job sequenziali e 4/4
  upload concorrenti completati (run `f1da2eb`).
- **Oltre T1 / HA / K8s / multi-host**: non provato e non dichiarato.

Il target Aegis 100 host / 5.000 eventi/s non si applica a Kraken. Un carico
oltre T1 richiede un nuovo benchmark e soglie dedicate; portare Kraken a
5.000 eventi/s, se richiesto, va misurato e documentato a parte senza
riusare numeri Aegis. Non usare i numeri T1 per dimensionare HA o più host.

Limiti configurati per l'analisi file: upload massimo 64 MiB
(`FILE_ANALYSIS_MAX_BYTES`) applicato dal middleware API e dal proxy nginx di
sviluppo (commit `7b62874`); il body multipart viene letto solo dopo auth e
rate limit e nginx usa `proxy_request_buffering off` (commit `0454115`);
timeout di analisi 30 s (`FILE_ANALYSIS_TIMEOUT_S`); upload API rate-limited a
60/min per IP client (`RATE_LIMIT_DEFAULT`); concorrenza di analisi limitata a
`FILE_ANALYSIS_MAX_CONCURRENT` (default 2 per processo, commit `5f1c309`;
executor bounded e UPDATE condizionali contro delete race in `a148853`); batch
di recupero worker 20 job per ciclo (`recover_pending_analysis_jobs`). Un
errore Redis sulla blacklist token rifiuta la richiesta autenticata
(fail-closed, commit `ca1965a`); il logout resta best-effort.
Il compose limita l'API a 1 CPU/1 GiB/300 pids, RDP 1 CPU/1 GiB/300 pids,
sensori 0,5 CPU/512 MiB/200 pids, database 0,5 CPU/512 MiB/200 pids, Redis
0,25 CPU/256 MiB/100 pids, broker 0,5 CPU/512 MiB/200 pids, controller 0,15
CPU/128 MiB/64 pids. Se lo storage non è disponibile, upload risponde 503 e
`/ops/storage` segnala l'errore senza fermare health/events/ingest; un errore
audit/commit rimuove l'oggetto appena salvato; i file temporanei `upload-*`
sono rimossi anche su cancellazione (commit `26cf138`). La quota resta
applicata dal ciclo retention orario. Questi limiti non sono stati sottoposti
a prove di esaurimento oltre T1.

## Upgrade e rollback applicativo

1. Prima dell'upgrade: backup cifrato (DB + config + storage + oggetti S3
   se `OBJECT_STORE_BACKEND=s3`) e verifica checksum; conserva l'immagine
   precedente taggata come rollback.
2. Applica le migrazioni con `alembic upgrade head` (in container o host con
   `DATABASE_URL` impostato). Le migrazioni 0001–0009 sono reversibili su
   SQLite (test) e Postgres reale (prova K2: 0009→0008→0009).
3. Avvia la nuova immagine/processo, controlla `/api/v1/health`, `/metrics` e
   i log.
4. Rollback: ferma il processo, ripristina l'immagine precedente; se la
   migrazione deve tornare indietro usa `alembic downgrade <revisione>`
   (reversibile per 0008/0009) oppure ripristina il backup DB con
   `scripts/restore.sh`. Non cancellare i backup prima del collaudo.

## Restore da backup

Usa `scripts/restore.sh --yes [--files ...] <db.sql.gz.gpg>` in finestra di
manutenzione (droppa lo schema `public`). `restore.sh` verifica il sidecar
`.sha256` dalla directory dell'archivio: il sidecar contiene solo il nome base
(portabile tra directory/host), con fallback per i vecchi sidecar a path
assoluto. Per ripristinare anche gli oggetti S3, includi `--files
kraken_s3_<ts>.tar.gz.gpg` ed esporta `OBJECT_STORE_BACKEND=s3` con le stesse
variabili `OBJECT_STORE_S3_*` del backup: bucket e prefisso devono coincidere
con il manifest e il bucket deve esistere sullo stack di destinazione.
Verifica dopo: conteggi tabelle, `schema_version`, `/api/v1/health`, oggetti
campioni, oggetti S3 e config.

**Trasferimento cross-host**: copia i `.gpg` e i rispettivi `.gpg.sha256`
insieme nella stessa directory di destinazione e trasferisci la passphrase
separatamente (secret manager/canale sicuro, file `0400` fuori dalla directory
backup). Su host B serve uno stack fresco con proprie credenziali DB/MinIO;
verifica con `cd <dir> && for f in kraken_*.gpg; do sha256sum -c "$f.sha256"; done`
e poi esegui `restore.sh` dalla stessa directory. Il drill K6 2026-12-26 ha
distrutto lo stack sorgente A prima del restore su uno stack B separato
(nuova rete/volumi/porte/credenziali/directory), ma sullo stesso demone
Docker: non è un host fisico separato né un RTO di produzione.

**Riesecuzione 2026-12-29** (base `7383012`, `elestio/minio:latest`):
`python scripts/k6_backup_restore_drill.py` exit 0; backup 71,3 s, restore
33,5 s, 4 archivi cifrati, conteggi/schema `0009`/config/storage/S3
verificati, failure modes (checksum, DB down, SQL rollback, S3 down+retry)
verificati, cleanup del drill pulito. Dettagli ed evidenza in
`docs/KRAKEN_BACKUP_RESTORE.md` e
`docs/benchmarks/5.0/raw/kraken-k6-drill-2026-12-29/evidence.json`.

**Backup e restore fail-closed**: `backup.sh` scrive in staging sotto
`BACKUP_DIR`, verifica i checksum prima di pubblicare archivi e sidecar
e registra lo stato in `BACKUP_STATUS_FILE` (default
`${BACKUP_DIR}/kraken_backup_status.json`, formato
`kraken-backup-status-v1`, `0600` di default e `0640` con gruppo API tramite
`BACKUP_STATUS_FILE_MODE`/`BACKUP_STATUS_GROUP_GID` nel pacchetto, senza segreti). `restore.sh` fa il
pre-stage/decrittografia di tutti gli archivi (inclusi file e S3) e
`object_store_backup.py validate` prima di toccare DB o file; il DB viene
ripristinato in una singola transazione (`psql --single-transaction`), poi i
file e infine gli oggetti S3. Un archivio corrotto, un checksum errato o un
manifest S3 incoerente fanno fallire il restore prima di qualunque modifica.
DB, file e S3 non sono atomici tra loro: se l'import S3 o il restore DB
fallisce, correggere la causa e rieseguire `restore.sh` con gli stessi archivi
(il DB viene riportato allo stato del backup, non a metà dump). Per il retry
del backup usare `BACKUP_RETRY_ATTEMPTS` (default 1) e
`BACKUP_RETRY_DELAY_SECONDS` (default 10); ogni tentativo fallito resta
registrato con stage/codice redatto e l'ultimo successo valido è preservato.

**Stato e RPO osservabili**: il cron `0 2 * * *` in `Dockerfile.backup` è
solo la schedulazione e non dimostra da solo il rispetto dell'RPO. Eseguire
periodicamente:

```bash
python scripts/backup_status.py check \
  --status-file /backups/kraken_backup_status.json \
  --archive-dir /backups --verify-content
# exit 0 ok; 1 stale/RPO superato; 2 never_run; 3 ultimo tentativo fallito; 4 invalid/archivio o checksum errato
```

Oppure leggere `GET /api/v1/ops/backup-status` (token con `ops:read`):
restituisce `state`, `alert`, `alert_reasons`, età dall'ultimo successo
(`age_seconds`), target RPO (`rpo_target_seconds`), `rpo_exceeded`, copertura
DB/config/storage/S3, `last_success`, `last_attempt` e
`consecutive_failures`. Un `alert=true` o un exit diverso da 0 richiede
intervento (controllare log, `last_attempt.error`, spazio disco, DB/S3,
checksum/archivi e retention). L'endpoint e la CLI sono il segnale di
allarme: non c'è invio automatico email/pager; configurare un consumer di
monitoring che interroghi uno dei due. Se lo stato manca o è illeggibile
l'API/CLI segnala `never_run`/`invalid`, non `ok`. Il compose confezionato
include `aegis-kraken-backup`, il pass-through S3 e il mount read-only del
volume backup in API (`0640`/GID); restano esterni clean install/upgrade,
round-trip S3 sul pacchetto e RPO produttivo misurato.

**Prova**: il drill K6 2026-12-26 (`a2ab8a7`/`91feab6`) ha verificato
`state=ok`, `alert=false`, checksum e copertura su stack A, failure-mode su
stack B (checksum errato, DB non disponibile, SQL invalido con rollback,
S3 non disponibile + retry) e cleanup pulito; RTO 13,756 s su secondo stack
isolato con dataset minimo. L'RPO produttivo nel tempo non è misurato dal
drill. Il compose di sviluppo passa `OBJECT_STORE_BACKEND` e le sette
`OBJECT_STORE_S3_*` a `kraken_backup`; il pacchetto attende la stessa
modifica dall'owner Packaging/CI (`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`).

## Rotazione credenziali

- `SECRET_KEY`: ruotare causa invalidazione dei JWT; richiede riavvio API.
  `token_version` utente invalida anche i refresh esistenti.
- `INTERNAL_API_KEY` / `KRAKEN_INTERNAL_API_KEY` / `SANDBOX_BROKER_TOKEN`:
  aggiornare insieme su API, broker, sensori/runner e controller; riavviare i
  componenti. Non loggare i valori.
- `SENSOR_KEY`: emessa una volta all'enrollment del nodo; revoca immediata
  dal pannello/API (`/api/v1/ops/sensors/{id}/revoke`), senza impatto sugli
  altri nodi. Il runner usa chiave e `SENSOR_NODE_ID` per config firmato e
  heartbeat.
- SSO (`KRAKEN_SSO_SECRET`): distinto da `SECRET_KEY`, minimo 32 caratteri.
- Backup: passphrase GPG in file 0400/secret manager; ruotarla richiede un
  nuovo backup (i vecchi restano leggibili solo con la vecchia passphrase).

## Storage pieno o quota

- Controlla `GET /api/v1/ops/storage` (policy, usage, ultimo ciclo retention)
  e le metriche `kraken_*` su `/metrics`.
- La retention K2 cancella prima i job più vecchi oltre i 90 giorni e, se
  sopra quota (`FILE_ANALYSIS_MAX_TOTAL_BYTES`, default 5 GiB), i job
  completati più vecchi; protegge i job `queued/running` recenti.
- Se la quota resta piena, libera spazio (backup, log, campioni) o aumenta la
  quota in modo pianificato; un errore storage mantiene il job e registra
  audit/metriche `retention.error`.
- Upload parziali più vecchi di `FILE_ANALYSIS_UPLOAD_STALE_HOURS` vengono
  rimossi dal ciclo retention locale; con backend S3 il file temporaneo
  `upload-*` viene rimosso subito dopo un upload riuscito e anche su errore o
  cancellazione (`finally` in `store_upload`, commit `26cf138`); resta la
  regola lifecycle del bucket per i multipart interrotti.
- Oggetti orfani con chiave API (`analysis-<12 hex>/<64 hex>`) non
  referenziati da job e più vecchi di `FILE_ANALYSIS_UPLOAD_STALE_HOURS`
  vengono eliminati con verifica dal ciclo retention (locale e S3, commit
  `26cf138`); audit `retention.analysis_orphan.delete`, metrica
  `reason="orphan"`. Se listing o delete fallisce resta errore e retry al
  ciclo successivo; chiavi legacy/non API non sono toccate.
- S3/MinIO è provato con MinIO reale (upload, analisi, delete verificato,
  retention, failure isolation): se MinIO/S3 non risponde, upload risponde
  503 e `/ops/storage` segnala l'errore senza fermare health/events/ingest.
  Versioning, delete marker, object lock e lifecycle del bucket restano
  responsabilità dell'operatore e non sono rimossi dall'applicazione.
- Packaging condiviso (non modificato da questa corsia): il diff
  dell'integratore su `feat/packaging-ci` (`0333aa0` aggiunge le 7 env
  `KRAKEN_OBJECT_STORE_S3_*` → `OBJECT_STORE_S3_*` e RDP `cap_drop: ALL` con
  `cap_add` allowlist; `28a92a9` aggiunge test di contratto) è stato rivisto e
  il mapping coincide con `app/core/config.py`. Restano da verificare E2E sul
  pacchetto ricostruito: round-trip S3 reale, login completo Xorg/XFCE,
  clean install/upgrade/uninstall. Handoff preciso in
  `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; SK-14 resta aperto finché
  l'integratore non completa queste prove. Il compose di sviluppo passa già
  tutte le variabili S3.

## Broker o decoy compromesso

- Isola il container/processo compromesso dalla rete condividendo solo la
  rete interna necessaria; il broker ha accesso al Docker socket: trattalo
  come host-equivalent (SK-04).
- Ruota `SANDBOX_BROKER_TOKEN`/`INTERNAL_API_KEY`; revoca le chiavi sensore;
  ricrea i container decoy da immagine pulita; non eseguire i comandi
  catturati dall'attaccante.
- Conserva log/eventi e backup prima di ricreare; verifica assenza di file
  aggiunti in `DATA_DIR`.
- Le decoy non devono essere esposte su Internet senza rete di laboratorio
  isolata (default loopback in compose dev).

## RDP decoy e telemetria

- Il container RDP esegue xrdp reale con account decoy usa-e-getta
  (`administrator`, `admin`, `kraken`); non usare password reali e non
  esporlo fuori da rete di laboratorio.
- `rdp/log_shipper.py` legge `/var/log/auth.log`, `/var/log/xrdp.log` e
  `/var/log/xrdp-sesman.log` e invia a `POST /api/v1/events/ingest` solo IP,
  porta, username, esito e `session_id` sintetico; password e contenuto della
  sessione non escono. Riconosce i formati reali `AUTHFAIL: user=... ip=...`
  e `++ created session (access granted): username ..., ip IP:PORTA`.
- Verifica salute: eventi `sensor_type=rdp` in timeline/API; una connessione
  TCP genera solo l'evento connessione, un login errato genera `RDP
  authentication failed`, un login riuscito genera `RDP session success`.
- Nella timeline della console il dettaglio comandi distingue
  `mode="emulated-banner"` (banner RDP emulato, non una sessione reale) da
  `mode="real-xrdp-container"` (container xrdp reale,
  `high_interaction=false`, `vm_isolation=false`).
- Se non arrivano eventi: controlla `KRAKEN_RDP_INGEST_ENABLED`,
  `KRAKEN_RDP_INGEST_URL`, `INTERNAL_API_KEY`, i log xrdp nel container e che
  l'immagine includa `xorgxrdp`, `dbus` e lo shipper corrente. Il container
  deve avviare Xorg e loggare `Session started successfully`; senza questi
  segnali non dichiarare funzionante il desktop RDP.
- Prova live riproducibile: `python scripts/k3_rdp_live_probe.py` (richiede
  `aegis-kraken:local` e `ubuntu:24.04`; costruisce target RDP dal Dockerfile
  corrente, client FreeRDP3 effimero e API isolata, verifica
  `credential_success=true` per `RDP session success`, poi pulisce container,
  rete, volumi e immagini temporanee e controlla `images_removed`).

## Pulizia Docker delle prove

Gli script di prova usano nomi/reti/volumi/porte dedicati ed etichetta
`kraken.test=<token>`. `scripts/isolated_docker.py::cleanup_evidence`
considera pulito solo se non restano `leftovers` etichettati né container con
il proprio prefisso (`own_running`); registra `shared_stack.added_outside` e
`removed_outside` senza fallire per variazioni esterne dello stack condiviso.
Il probe RDP include `images_removed` nel risultato `cleanup`.

## Analisi dinamica nativa (QEMU/KVM) e provider legacy

- Il provider predefinito è `DETONATION_PROVIDER=native`. Su host Linux/KVM
  con golden image/manifest approvato e QEMU disponibile nel contesto del
  worker, il preflight reale può risultare `available`; l'immagine
  `aegis-kraken` include QEMU e il gate provider in container è PASS, ma il
  Compose di default non monta `/dev/kvm` né golden image. Su
  Windows/Docker Desktop, senza `/dev/kvm`, senza golden image/manifest o senza
  l'overlay dedicato resta `blocked`/`not_available`. Il triage statico Kraken
  resta disponibile e non diventa mai `clean`.
- Controlla `GET /api/v1/ops/runtime/vm-preflight` e
  `GET /api/v1/ops/analysis-capabilities` prima di dichiarare disponibile
  l'engine detonation. Un job non eseguito o bloccato riporta uno stato
  esplicito (`not_available`/`blocked`/`error`) senza verdict/score; un
  provider CAPE/HTTP opt-in irraggiungibile produce
  `detonation.status=error` con `provenance` static-only.
- La configurazione Compose richiede di montare `/dev/kvm`, golden image e
  manifest read-only e una work dir scrivibile; overlay
  `docker-compose.native-vm.yml` e immagine con QEMU inclusa. Schema e limiti
  in `docs/KRAKEN_VM_RUNTIME.md` §6. I gate reali 2026-12-30 sono PASS su host
  WSL2/KVM (runtime v2, boundary 35/35, provider in container con `/dev/kvm`);
  guest Windows, `high_interaction`, escape/stress su host fisico e
  `docker compose run` del gate restano aperti/non provati. Dettagli in
  `docs/KRAKEN_DETONATION.md`, `docs/KRAKEN_VM_RUNTIME.md` e
  `docs/KRAKEN_CLAIM_MATRIX.md`.

## Profili VM/high-interaction non disponibili

Non simulare il superamento del gate: se il preflight riporta
`available=false` o manca un host KVM/golden image approvata, la detonazione
nativa resta disabilitata/non supportata e `high_interaction` resta sempre
`not available` (non implementato). Usa deception simulata/container a rischio
basso e triage statico; non presentare il native lab come VM sandbox.

## Log, salute e metriche

- `GET /api/v1/health`, `GET /metrics`, `GET /api/v1/ops/sensors/telemetry`
  (stato nodi, listener, ingest/drop, latenza, last error), log applicativi
  in `LOGS_DIR`.
- Non inserire segreti nei ticket o nei log; i comandi catturati sono redatti
  best-effort e le password sono hash keyed.
