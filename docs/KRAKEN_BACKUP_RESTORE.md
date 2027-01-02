# Kraken 5.0 — backup, restore e drill (K6)

Data prova: 2026-12-26 (drill cross-host con due stack isolati:
`kraken-k6drill-672ead88-*` sorgente → `kraken-k6drill-55468945-*`
destinazione, con stato/RPO osservabile e failure-mode restore). Script:
`services/kraken/scripts/backup.sh`, `scripts/backup_status.py`,
`services/kraken/scripts/restore.sh`,
`services/kraken/scripts/object_store_backup.py`, harness
`services/kraken/scripts/k6_backup_restore_drill.py`.

## Verifica 2026-12-29 (worktree `5.0/par-kraken-analysis`, base `7383012`)

Drill rieseguito in ambiente disposable con immagine `elestio/minio:latest`
pullata (digest `sha256:25348a257f1ece1b192f25f6cd9854618fa86422ac87b494b5d4e629c556d4bd`)
e Docker 29.10.2:
`python scripts/k6_backup_restore_drill.py` -> exit 0 (started
`2026-12-29T16:02:54Z`, finished `16:07:22Z`, durata ~268 s):

- backup GPG DB+config+storage+S3 71,3 s, restore 33,5 s; 4 archivi cifrati
  (`kraken_backup_...sql.gz.gpg`, `kraken_config_...tar.gz.gpg`,
  `kraken_storage_...tar.gz.gpg`, `kraken_s3_...tar.gz.gpg`), sidecar
  `.sha256` relativi, `plaintext_markers_found=false`;
- conteggi DB prima/dopo `analysis_jobs=2`, `attack_events=1`,
  `attack_commands=1`, `users=1`; schema `0009`; health query ok; config,
  malware, oggetto locale e oggetto S3 (27 B, SHA-256) ripristinati;
- failure modes verificati: checksum mismatch rifiutato prima di modificare
  il DB, DB non disponibile, SQL interrotto con rollback, S3 non disponibile
  poi retry exit 0; `secrets_in_logs=false`;
- cross-host: secondo stack Docker isolato (nuova rete/volumi/porte/
  credenziali/directory) dopo la distruzione del primo; non e' un host fisico
  separato;
- cleanup del drill: `clean=true`, `leftovers`/`own_running` vuoti. Nota: nel
  corso del run lo stack condiviso e' passato da 25 a 22 container per la
  rimozione esterna di 3 container `aegis-par-agents-network-*` non
  appartenenti al drill (`added_outside=[]`); il drill non li ha toccati.
  Evidenza JSON: `docs/benchmarks/5.0/raw/kraken-k6-drill-2026-12-29/evidence.json`.
- Limiti invariati: RPO produttivo non misurato (`rpo_seconds=null`, target
  86400 s, `backup_status.state=ok`), nessun test su volumi grandi, host
  fisico separato o versioning/object lock.

## Cosa entra nel backup

1. **Database PostgreSQL** (`pg_dump --no-owner --no-acl | gzip`) cifrato con
   GPG simmetrico AES256 → `kraken_backup_<timestamp>.sql.gz.gpg` + `.sha256`.
2. **Configurazione** (`.env`, `data`, `reports`, `plugins` se presenti in
   `APP_DIR`) in tar.gz cifrato → `kraken_config_<timestamp>.tar.gz.gpg` +
   `.sha256`.
3. **Storage campioni/oggetti esterni locali**
   (`FILE_ANALYSIS_STORAGE_DIR`, `MALWARE_DIR`) quando sono fuori da
   `APP_DIR/data`: tar.gz cifrato con entry `storage/<basename>/...` →
   `kraken_storage_<timestamp>.tar.gz.gpg` + `.sha256`. Se sono dentro
   `APP_DIR/data` sono già nell'archivio configurazione.
4. **Oggetti S3** quando `OBJECT_STORE_BACKEND=s3`: l'helper
   `object_store_backup.py` esporta tutti gli oggetti sotto
   `OBJECT_STORE_S3_PREFIX` in `manifest.json` + `objects/<sha256(key)>.bin`,
   poi `backup.sh` crea il tar.gz cifrato
   `kraken_s3_<timestamp>.tar.gz.gpg` + `.sha256`. Il manifest registra
   bucket, prefisso, `key`, `file`, `size`, `sha256`; l'import verifica
   checksum, dimensione, prefisso, nomi file e uguaglianza
   bucket/prefisso, poi verifica `HeadObject.ContentLength`.

Ogni archivio `.gpg` ha un sidecar `.sha256` che registra **solo il nome base
dell'archivio**, non il path assoluto: archivio e sidecar possono essere
copiati insieme in un'altra directory o su un altro host e verificati lì con
`cd <dir> && sha256sum -c <archivio>.sha256`. `backup.sh` scrive il sidecar
dalla directory dell'archivio; `restore.sh` verifica dalla stessa directory e
mantiene un fallback per i vecchi sidecar con path assoluto (validi solo se il
file originale esiste ancora a quel path). Un sidecar basename con hash errato
non ricade nel fallback legacy: il controllo fallisce chiuso (fix `981f021`).
Su Git Bash/MSYS `sha256sum` può
prefixare il nome con `*` (modalità binaria): il formato resta valido per
`sha256sum -c` GNU.

5. **Redis** non è incluso: contiene solo blacklist token, refresh/SSO `jti`
   monouso e contatori con TTL; è ricostruibile vuoto senza perdita di dati
   applicativi.

La passphrase sta in un file separato (`BACKUP_PASSPHRASE_FILE`, permessi
0400, fuori da `BACKUP_DIR`); non viene mai scritta nel bundle cifrato né
stampata nei log. La retention dei backup è `BACKUP_RETENTION_DAYS`
(default 30) per `.gpg` e `.sha256` (inclusi `kraken_s3_*.gpg`).

Ogni run scrive prima gli archivi in una directory di staging
`${BACKUP_DIR}/.stage.<timestamp>.<pid>` sotto `BACKUP_DIR`: verifica i
checksum lì, poi pubblica archivi e sidecar nella directory finale. Un run
interrotto o fallito non lascia archivi parziali visibili e lo staging viene
rimosso all'uscita. Dopo la pubblicazione, `backup_status.py record-success`
verifica esistenza, dimensione, sidecar e copertura di DB/config/storage/S3 e
scrive atomicamente lo stato (`0600`); `on_exit` di `backup.sh` registra
invece `record-failure` conservando l'ultimo successo valido. Storage locale
configurato ma mancante è un errore esplicito (`storage_path_missing`), non
una copertura silenziosamente ridotta.

`backup.sh` supporta retry configurabili: `BACKUP_RETRY_ATTEMPTS` (default 1,
numero di tentativi totali) e `BACKUP_RETRY_DELAY_SECONDS` (default 10). Ogni
tentativo riesegue lo script in un processo pulito e incrementa `attempt`; se
tutti falliscono lo stato resta `failed` con `consecutive_failures` e l'ultimo
successo precedente resta in `last_success`. Gli errori registrati sono
codici/stage redatti: nessuna password, passphrase o chiave S3 finisce nello
stato o nei log.

Variabili S3 lette dall'helper (le stesse dell'app):
`OBJECT_STORE_BACKEND=s3`, `OBJECT_STORE_S3_BUCKET`,
`OBJECT_STORE_S3_PREFIX` (default `kraken-samples`, prefisso vuoto rifiutato),
`OBJECT_STORE_S3_ENDPOINT`, `OBJECT_STORE_S3_ACCESS_KEY`,
`OBJECT_STORE_S3_SECRET_KEY`, `OBJECT_STORE_S3_REGION`,
`OBJECT_STORE_S3_USE_SSL` (default true). L'helper richiede `boto3`: nel
container `Dockerfile.backup` sono installati `python3` e `py3-boto3`
(immagine costruita e verificata il 2026-12-26: boto3 1.28.12, helper
eseguibile); su host usare `PYTHON_BIN` per puntare al Python con boto3.
Il compose di sviluppo `services/kraken/docker-compose.yml` ora passa
`OBJECT_STORE_BACKEND` e tutte le sette variabili `OBJECT_STORE_S3_*` al
servizio `kraken_backup` (commit `b57dca7`; test
`test_compose_exposure.py::test_backup_service_receives_object_store_env_without_literal_secrets`
e `docker compose config` verificato con valori fittizi). Il compose del
pacchetto (`packaging/server/kraken/docker-compose.yml`, ownership
Packaging/CI) deve ancora ricevere lo stesso pass-through: richiesta e criteri
di accettazione in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`.

## Modalità container e restore

- `BACKUP_DB_CONTAINER=<container>`: esegue `pg_dump` dentro un container
  PostgreSQL attivo (`docker exec`), utile se l'host non ha `pg_dump`.
- `RESTORE_DB_CONTAINER=<container>`: esegue `psql` dentro il container per
  drop schema, restore e verifica.
- `restore.sh [--yes] [--files <archive.tar.gz.gpg>]... <backup.sql.gz.gpg>`:
  esegue un pre-stage fail-closed **prima** di toccare DB o file:
  verifica i sidecar `.sha256` dalla directory dell'archivio (basename
  portabile, fallback legacy solo per sidecar legacy), decifra ogni archivio
  in una directory temporanea e valida l'integrità; per gli archivi
  `kraken_s3_*.tar.gz.gpg` esegue `object_store_backup.py validate`
  (manifest, chiavi, dimensione e SHA-256 degli oggetti) senza creare client
  S3 né contattare il bucket. Se un archivio è corrotto, incompleto o con
  manifest incoerente, il restore termina prima di qualsiasi modifica.
  Solo dopo il pre-stage droppa e ricrea lo schema `public` e ripristina il
  dump con `psql -v ON_ERROR_STOP=1 --single-transaction` (un errore SQL
  annulla l'intera transazione e lo schema/righe precedenti restano
  leggibili). Poi copia gli archivi file staged in `RESTORE_APP_DIR` e per
  ultimo importa in S3 con `object_store_backup.py` gli oggetti validati;
  l'import richiede `OBJECT_STORE_BACKEND=s3` e le stesse variabili
  `OBJECT_STORE_S3_*` del backup (bucket/prefisso verificati contro il
  manifest, upload dopo la verifica di tutti gli oggetti). `--yes` o
  `RESTORE_YES=1` saltano la conferma interattiva (per drill/automazione).
  Se il restore è interrotto tra DB, file e S3, lo stato non è atomico tra le
  tre risorse: correggere la causa e rieseguire `restore.sh` con gli stessi
  archivi (operazione ripetibile; l'import S3 ricarica oggetti con gli stessi
  checksum).
- Trasferimento su un altro host: copiare nella stessa directory di
  destinazione tutti i `.gpg` e i rispettivi `.gpg.sha256`; trasferire la
  passphrase separatamente (secret manager o canale sicuro, mai nello stesso
  archivio o nella stessa directory dei backup). Su host B serve uno stack
  fresco con proprie credenziali DB/MinIO e bucket/prefisso S3 già esistenti;
  `restore.sh` verifica i checksum dalla directory ricevuta e non richiede i
  path di origine. `BACKUP_PASSPHRASE_FILE` su host B punta alla copia locale
  della passphrase.
- Su Git Bash/MSYS i path Windows sono convertiti con `cygpath` per `tar`
  (evita che `C:` sia letto come host remoto); per `sha256sum` i checksum
  usano lo stesso path convertito. Su Linux il comportamento è invariato.

## Esito del drill reale

### Run cross-host 2026-12-26 con status/RPO e failure-mode (codici `a2ab8a7` + `91feab6`)

Eseguito con PostgreSQL 16 e MinIO (`elestio/minio:latest`, digest
`sha256:25348a...`) in **due stack Docker isolati separati** sullo stesso
demone Docker: è una prova di restore su un secondo stack usa-e-getta, non su
un secondo host fisico. Dettaglio in `docs/KRAKEN_REAL_INTEGRATION.md`.

- sorgente A: rete `kraken-k6drill-672ead88-net`, Postgres 16
  `kraken-k6drill-672ead88-pg` (porta host 43723), MinIO
  `kraken-k6drill-672ead88-minio` (porta host 43724);
- destinazione B: rete `kraken-k6drill-55468945-net`, Postgres 16
  `kraken-k6drill-55468945-pg` (porta host 43758), MinIO
  `kraken-k6drill-55468945-minio` (porta host 43760), con credenziali DB e
  MinIO diverse da A; bucket destinazione verificato vuoto prima del restore;
- backup `backup.sh`: 25,195 s; quattro archivi cifrati DB 4.305 byte, config
  394 byte, storage locale 271 byte, S3 564 byte (manifest + 1 oggetto da 27
  byte); sidecar `.sha256` con solo il basename dell'archivio, checksum ok;
  nessun marker in chiaro (SQL, contenuti, oggetto S3, passphrase,
  `SECRET_KEY`, password DB/MinIO); passphrase e password assenti da
  stdout/stderr di `backup.sh` e `restore.sh` (`secrets_in_logs=false`);
- stato/RPO: `backup_status.json` verificato con
  `backup_status.py check --verify-content` → `state=ok`, `alert=false`,
  `rpo_target_seconds=86400`, `rpo_exceeded=false`, `checksums_verified=true`,
  copertura DB/config/storage/S3 (`storage_local.mode=archive_and_in_config`,
  `s3.mode=included`), nessun segreto nello stato o nei log; endpoint
  `GET /api/v1/ops/backup-status` coperto dai test unitari/API (richiede
  `ops:read`, 401 senza auth, `alert=true` su stato mancante/scaduto/fallito).
  La pagina Operations (console Kraken standalone) mostra il banner
  `#ops-backup-status` caricato in modo indipendente dal resto dei pannelli:
  stato, motivi, target RPO, ultimo successo, età, RPO superato, ultimo
  tentativo fallito (stage/codice e fallimenti consecutivi), errori di
  validazione e schedule. Solo `state=ok` con `alert=false` e
  `status_file_present=true` usa il tono `ok`; qualunque altro payload o
  errore di caricamento resta in allarme e dichiara lo stato come non noto
  (nessun falso verde). Il banner non mostra `error_message` e usa solo
  `textContent`; coperto da `test_ui_k5.py` anche con verifica Node delle
  funzioni di presentazione, non ancora da browser E2E;
- trasferimento: solo i 4 `.gpg` e i 4 `.sha256` copiati in una directory
  distinta (`transferred-backups`); passphrase copiata a parte in un file
  `0400` separato; **prima del restore** stack A distrutto (container, volumi,
  network) e directory locali rimosse, con `leftovers` A vuoto;
- restore su B: 13,756 s; conteggi identici prima/dopo (`users=1`,
  `attack_events=1`, `attack_commands=1`, `analysis_jobs=2`), schema `0009`,
  health query ok, comando `id`, SHA-256 di malware e oggetto locale, `.env`
  e report ripristinati; oggetto S3 ripristinato con la stessa chiave
  `kraken-samples/k6-s3-job/dddd...`, 27 byte, SHA-256 uguale, `HeadObject`
  27 byte, riga `analysis_jobs` S3 e `storage_path` ripristinati; un solo
  oggetto nel prefisso dopo il restore;
- failure-mode reali su host B (tutti su stack B usa-e-getta, prima dello
  stato finale ripristinato):
  - **checksum mismatch**: archivio DB manomesso → `restore.sh` exit 1,
    righe e schema preservati (`rows_preserved=true`,
    `schema_version_preserved=true`), nessuna modifica a DB/file;
  - **container DB mancante**: `RESTORE_DB_CONTAINER` inesistente → exit 1,
    righe e schema preservati;
  - **restore interrotto/SQL invalido**: payload SQL con `CREATE TABLE`
    parziale + errore → exit 1, tabella parziale assente e
    `--single-transaction` mantiene righe/schema precedenti;
    `secrets_in_logs=false`;
  - **S3 non disponibile poi retry**: endpoint MinIO errato al primo restore →
    exit 1, 0 oggetti S3 caricati, nessuna perdita di righe/schema; secondo
    restore con endpoint corretto → exit 0, oggetto S3 con SHA-256 corretto e
    riga/schema preservati; `secrets_in_logs=false`;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`; stack
  condiviso 20 container prima e 20 dopo (`unchanged=true`); directory
  temporanee rimosse; immagine MinIO rimossa dopo il run completo.
- RTO misurato: 13,756 s (secondo stack isolato, dataset minimo; non è un
  RTO di produzione con storage grande).
- RPO: target 86.400 s (24 h) con schedule giornaliero; il drill verifica
  che l'età dell'ultimo backup valido sia osservabile e sotto target
  (`status.age_seconds`), ma `rpo_seconds=null` e `measured=false` nel JSON:
  la prova non misura l'RPO produttivo nel tempo.

### Run cross-host precedente 2026-12-26 (codici `c44e0d7` + `981f021`)

Stesso schema A→B minimo: `kraken-k6drill-79deccdf-*` → `kraken-k6drill-1d942531-*`,
backup 16,635 s / restore 15,293 s, 4 archivi DB 4.303 B/config 393 B/storage
270 B/S3 564 B, `secrets_in_logs=false`, cleanup pulito e stack 20→20.
Conservato come storico; superato dal run con status/RPO e failure-mode.

### Run storici (stack singolo)

- same-stack con MinIO (`kraken-k6drill-b52d046f-*`, codice `b57dca7`):
  backup 16,994 s / restore 11,844 s, 4 archivi DB 4.299 B, config 395 B,
  storage 270 B, S3 565 B, `secrets_in_logs=false`, cleanup pulito, stack
  22→22;
- stessi run same-stack del 2026-12-26: 14,753/11,036 s e 14,991/10,091 s;
- drill locale 2026-12-25 (solo PostgreSQL, nessun S3): 8,806 s backup /
  6,32 s restore con `analysis_jobs=1`.

## RPO osservabile, stato e schedulazione

`Dockerfile.backup` include il crontab:

```cron
0 2 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1
```

L'immagine del servizio backup contiene quindi uno scheduler giornaliero alle
02:00 (fuso orario del container). **Il cron configurato non equivale a RPO
rispettato**: l'RPO si misura dall'età dell'ultimo backup valido e da un
fallimento rilevato. `backup.sh` ora registra lo stato in
`BACKUP_STATUS_FILE` (default `${BACKUP_DIR}/kraken_backup_status.json`,
formato `kraken-backup-status-v1`, permessi `0600` di default, `0640` solo con
`BACKUP_STATUS_FILE_MODE=0640` e `BACKUP_STATUS_GROUP_GID` (fallback `0600` per
qualsiasi altro valore), scritto con rename atomico, senza segreti):

- `last_attempt`: timestamp inizio/fine, durata, esito, `attempt`, stage/codice
  errore redatto;
- `last_success`: timestamp inizio/fine, durata, lista archivi (`database`,
  `config`, `storage`, `s3`) con nome, dimensione e SHA-256, copertura
  (`storage_local` e `s3`: incluso/atteso/non configurato), `checksums_verified`
  e `rpo` (target default 86400 s, schedule `0 2 * * *`);
- `consecutive_failures` e `updated_at`.

`backup_status.py check --status-file <file> [--archive-dir <dir>]
[--verify-content] [--now <iso>]` valuta lo stato e stampa il JSON:

| Exit | `state` | Significato |
|---|---|---|
| 0 | `ok` | ultimo backup valido presente, checksum/archivi verificati, età ≤ RPO target, nessun fallimento pendente |
| 1 | `stale` | età dall'ultimo successo superiore al target RPO (o `alert` per ritardo) |
| 2 | `never_run` | stato o `last_success` assenti: nessun backup valido registrato |
| 3 | `failed` | ultimo tentativo fallito (`consecutive_failures > 0`) |
| 4 | `invalid` | stato JSON non valido, archivio/sidecar mancante, dimensione o SHA-256/checksum errato, target RPO non valido |

Senza `--verify-content` controlla esistenza, dimensione e sidecar/checksum
dichiarati; con `--verify-content` ricalcola lo SHA-256 del contenuto degli
archivi. `status_file` mancante o JSON malformato fallisce chiuso (`invalid` o
`never_run`, non `ok`). L'età è calcolata da `last_success.finished_at`.

Lo stesso valutatore è esposto in sola lettura da
`GET /api/v1/ops/backup-status` (permesso `ops:read`, 401 senza auth):
restituisce `state`, `alert`, `alert_reasons`, `rpo_target_seconds`,
`rpo_exceeded`, `age_seconds`, `last_success`, `last_attempt`,
`consecutive_failures`, `coverage`, `checksums_verified` e
`status_file_present`. La risposta è un segnale esplicito di allarme
(`alert=true` e `state` in `never_run`/`stale`/`failed`/`invalid`), non un
invio di notifiche: l'integrazione con un consumer di monitoring/pager
(lettura periodica dell'endpoint o `backup_status.py check` con exit code)
resta a carico dell'operatore/owner monitoring. L'endpoint legge
`BACKUP_STATUS_FILE` (default `/backups/kraken_backup_status.json` nel
container API). Nel compose confezionato il servizio `aegis-kraken-backup`
monta il volume `kraken_backup_data` in scrittura e l'API lo monta read-only a
`/backups`; lo status è scritto `0640` con gruppo `AEGIS_KRAKEN_UID` (default
`1000`), quindi l'API lo legge senza permessi world-readable. La passphrase è
creata una tantum da `postinst` in
`/opt/aegis/kraken/secrets/backup_passphrase` (root `0400`) o da
`configure-server.ps1` su Windows; prova reale: file `640 0:1000` letto
dall'UID `1000` (`docs/benchmarks/5.0/raw/kraken-backup-status-permissions-2026-12-30.txt`).

- **Target RPO: ≤ 24 h** con un backup giornaliero riuscito. L'RPO effettivo
  è l'età dall'ultimo backup valido (fino a 24 h con schedule 02:00) più il
  tempo di rilevare e riparare un run fallito: lo stato e l'allarme
  osservabili permettono di rilevarlo, ma l'RPO produttivo nel tempo non è
  misurato dal drill e nessun pager/email è incluso.
- **Non misurato dal drill**: il K6 espone `rpo_target_seconds: 86400`,
  `rpo_seconds: null`, `rpo_definition.measured: false`,
  `rpo_definition.observable_backup_status: true` e
  `backup_status.state=ok`; misura finestra di backup, stato, età e RTO.
- Host senza container/scheduler: pianificare `backup.sh` (cron/systemd
  timer) e configurare un controllo periodico di `backup_status.py check`
  (exit diverso da 0 = allarme) o dell'endpoint API.

## Limiti e rischi

- Il backup contiene `.env` (quindi segreti applicativi) ma è cifrato con
  GPG AES256; la passphrase deve stare in un secret manager/file separato e
  ruotabile. Senza passphrase il backup non è recuperabile.
- Il drill non copre volumi grandi né un restore su un host fisico separato o
  su Windows pulito: il run cross-host 2026-12-26 usa un secondo stack Docker
  isolato sullo stesso demone (nuova rete/volumi/porte/credenziali/directory)
  dopo la distruzione del primo stack; S3/MinIO è coperto con un oggetto e un
  prefisso dedicati. Non è un RTO/RPO di produzione.
- RPO/alert: il target ≤24 h dipende dallo scheduler incluso o da uno esterno
  e dal monitoraggio dei fallimenti; stato JSON, CLI ed endpoint API espongono
  il segnale di allarme, ma non è configurato alcun trasporto di notifica
  (email/pager) né un alert automatico esterno. L'RPO produttivo nel tempo
  resta da misurare in esercizio.
- La verifica legacy di `restore.sh` controlla il path assoluto registrato nel
  vecchio sidecar: se l'archivio è stato spostato senza rigenerare il sidecar
  e il vecchio path non esiste più, il restore rifiuta il backup (comportamento
  fail-closed).
- Il ripristino DB usa `psql --single-transaction`: un errore SQL annulla la
  transazione, ma il restore non è atomico tra DB, file locali e S3 (vedi
  sopra). Non sono provati volumi grandi, interruzioni a metà upload S3,
  versioning/object lock né restore su host fisico separato/Windows pulito.
- Stato e API backup contengono nomi archivi, SHA-256, timestamp, stage/codice
  errore e copertura, non segreti; lo stato è `0600` di default e `0640` con
  gruppo API (`BACKUP_STATUS_FILE_MODE`/`BACKUP_STATUS_GROUP_GID`) sul
  filesystem del container backup. Nel compose confezionato il volume
  `kraken_backup_data` è montato read-only in API e la prova container reale
  ha verificato file `640 0:1000` leggibile dall'UID `1000`
  (`docs/benchmarks/5.0/raw/kraken-backup-status-permissions-2026-12-30.txt`).
- Il backup S3 copre solo gli oggetti sotto `OBJECT_STORE_S3_PREFIX`
  (prefisso vuoto rifiutato); versioning, delete marker, object lock e
  lifecycle del bucket restano dell'operatore. Non è un backup incrementale:
  ogni run esporta l'intero prefisso (limite 100.000 oggetti, 1.000 pagine
  di listing).
- Test unit: `test_backup_status.py` (15: stato/RPO, archivio mancante/parziale/tamper, exit code CLI, API 401/stale/failed, redazione), `test_backup_scripts.py` (12: staging/status/copertura, fallimento DB/S3, storage mancante, retry e recovery, restore single-transaction, checksum/tar/S3 invalidi prima di DB/file, S3 failure+retry, nessun segreto), `test_object_store_backup.py` (11, incluso `validate` senza client S3), più `test_compose_exposure.py` (4) e test retention/storage esistenti.
- DB, file locali e S3 non sono ripristinati in modo atomico: se l'import
  S3 fallisce dopo il restore DB, correggere la causa (env/credenziali/rete)
  e rieseguire `restore.sh` con lo stesso archivio; il manifest e i checksum
  impediscono import parziali da file corrotti. Il pre-stage e la transazione
  DB evitano modifiche su archivio/SQL invalido, ma non esiste un commit
  distribuito tra PostgreSQL, filesystem e S3.
- Il ripristino DB droppa lo schema `public`: richiede finestra di
  manutenzione e stop del traffico API.
- I file di backup hanno `umask 077`; verificarne i permessi sul filesystem di
  destinazione.

## Verifica rapida operatore

```bash
# Stato/RPO: exit 0 ok, 1 stale, 2 never_run, 3 failed, 4 invalid
python scripts/backup_status.py check \
  --status-file /backups/kraken_backup_status.json \
  --archive-dir /backups --verify-content
# Endpoint API (richiede token con ops:read)
# curl -fsS -H "Authorization: Bearer $TOKEN" \
#   http://127.0.0.1:8000/api/v1/ops/backup-status

# Backup (esempio Linux/Compose, pg_dump locale)
BACKUP_PASSPHRASE_FILE=/run/secrets/backup_passphrase \
BACKUP_DIR=/backups APP_DIR=/app DB_HOST=... DB_USER=... DB_PASSWORD=... DB_NAME=... \
bash scripts/backup.sh

# Backup con oggetti S3 (stesse variabili OBJECT_STORE_S3_* dell'app)
OBJECT_STORE_BACKEND=s3 OBJECT_STORE_S3_BUCKET=kraken-samples \
OBJECT_STORE_S3_PREFIX=kraken-samples OBJECT_STORE_S3_ENDPOINT=https://s3... \
OBJECT_STORE_S3_ACCESS_KEY=... OBJECT_STORE_S3_SECRET_KEY=... \
OBJECT_STORE_S3_REGION=... OBJECT_STORE_S3_USE_SSL=true \
BACKUP_PASSPHRASE_FILE=/run/secrets/backup_passphrase \
BACKUP_DIR=/backups APP_DIR=/app DB_PASSWORD=... \
bash scripts/backup.sh

# Restore DB + configurazione + storage (+ S3 se --files kraken_s3_... con
# OBJECT_STORE_BACKEND=s3 e variabili OBJECT_STORE_S3_* del bucket corretto)
BACKUP_PASSPHRASE_FILE=/run/secrets/backup_passphrase DB_PASSWORD=... \
cd /backups
for f in kraken_*.gpg; do sha256sum -c "$f.sha256"; done

BACKUP_PASSPHRASE_FILE=/run/secrets/backup_passphrase DB_PASSWORD=... \
bash scripts/restore.sh --yes \
  --files /backups/kraken_config_<ts>.tar.gz.gpg \
  --files /backups/kraken_storage_<ts>.tar.gz.gpg \
  --files /backups/kraken_s3_<ts>.tar.gz.gpg \
  /backups/kraken_backup_<ts>.sql.gz.gpg

# Trasferimento su host B: copiare .gpg e .gpg.sha256 nella stessa directory,
# trasferire la passphrase a parte, poi verificare dalla directory e restorare
# con le credenziali/DB/S3 propri di host B.
# scp /backups/kraken_*_<ts>.* user@host-b:/backups/
# cd /backups && for f in kraken_*.gpg; do sha256sum -c "$f.sha256"; done
```
