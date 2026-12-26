# Kraken 5.0 — backup, restore e drill (K6)

Data prova: 2026-12-26 (drill cross-host con due stack isolati:
`kraken-k6drill-79deccdf-*` sorgente → `kraken-k6drill-1d942531-*`
destinazione). Script: `services/kraken/scripts/backup.sh`,
`services/kraken/scripts/restore.sh`,
`services/kraken/scripts/object_store_backup.py`, harness
`services/kraken/scripts/k6_backup_restore_drill.py`.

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
  verifica il sidecar `.sha256` dalla directory dell'archivio (basename
  portabile, fallback legacy), decifra, droppa e ricrea lo schema `public`,
  ripristina il dump con `psql -v ON_ERROR_STOP=1`, poi estrae gli archivi
  file in `RESTORE_APP_DIR`. Un archivio con nome `kraken_s3_*.tar.gz.gpg`
  viene invece estratto in una directory temporanea e importato in S3 con
  `object_store_backup.py`; richiede `OBJECT_STORE_BACKEND=s3` e le stesse
  variabili `OBJECT_STORE_S3_*` usate dal backup (bucket e prefisso devono
  coincidere con il manifest, altrimenti l'import fallisce senza caricare
  nulla). `--yes` o `RESTORE_YES=1` saltano la conferma interattiva (per
  drill/automazione).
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

### Run cross-host 2026-12-26 (codici `c44e0d7` + `981f021`)

Eseguito con PostgreSQL 16 e MinIO (`elestio/minio:latest`) in **due stack
Docker isolati separati** sullo stesso demone Docker: è una prova di restore
su un secondo stack usa-e-getta, non su un secondo host fisico. Dettaglio in
`docs/KRAKEN_REAL_INTEGRATION.md`.

- sorgente A: rete `kraken-k6drill-79deccdf-net`, Postgres 16
  `kraken-k6drill-79deccdf-pg` (porta host 55549), MinIO
  `kraken-k6drill-79deccdf-minio` (porta host 55550);
- destinazione B: rete `kraken-k6drill-1d942531-net`, Postgres 16
  `kraken-k6drill-1d942531-pg` (porta host 55888), MinIO
  `kraken-k6drill-1d942531-minio` (porta host 55891), con password DB e
  credenziali MinIO diverse da A; bucket destinazione verificato vuoto prima
  del restore;
- backup `backup.sh`: 16,635 s; quattro archivi cifrati DB 4.303 byte, config
  393 byte, storage locale 270 byte, S3 564 byte (manifest + 1 oggetto da 27
  byte); sidecar `.sha256` con solo il basename dell'archivio (verificato),
  checksum ok; nessun marker in chiaro (SQL, contenuti, oggetto S3,
  passphrase, `SECRET_KEY`, password DB/MinIO); passphrase e password assenti
  da stdout/stderr di `backup.sh` e `restore.sh` (`secrets_in_logs=false`);
- trasferimento: solo i 4 `.gpg` e i 4 `.sha256` copiati in una directory
  distinta (`transferred-backups`); passphrase copiata a parte in un file
  `0400` separato; **prima del restore** stack A distrutto (container, volumi,
  network) e directory locali rimosse, con `leftovers` A vuoto;
- restore su B: 15,293 s; conteggi identici prima/dopo (`users=1`,
  `attack_events=1`, `attack_commands=1`, `analysis_jobs=2`), schema `0009`,
  health query ok, comando `id`, SHA-256 di malware e oggetto locale, `.env`
  e report ripristinati;
- oggetto S3 ripristinato con la stessa chiave
  `kraken-samples/k6-s3-job/dddd...`, 27 byte, SHA-256 uguale, `HeadObject`
  27 byte, riga `analysis_jobs` S3 e `storage_path` ripristinati; un solo
  oggetto nel prefisso dopo il restore;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`; stack
  condiviso 20 container prima e 20 dopo (`unchanged=true`); immagine MinIO
  `sha256:25348a...` rimossa dopo il run e directory temporanee rimosse.
- RTO misurato: 15,293 s (secondo stack isolato, dataset minimo; non è un
  RTO di produzione con storage grande).
- RPO: target 86.400 s (24 h) con schedule giornaliero; `rpo_seconds=null` e
  `measured=false` nel JSON del drill. Il drill misura finestra di backup e
  RTO, non l'RPO.

### Run storici (stack singolo)

- same-stack con MinIO (`kraken-k6drill-b52d046f-*`, codice `b57dca7`):
  backup 16,994 s / restore 11,844 s, 4 archivi DB 4.299 B, config 395 B,
  storage 270 B, S3 565 B, `secrets_in_logs=false`, cleanup pulito, stack
  22→22;
- stessi run same-stack del 2026-12-26: 14,753/11,036 s e 14,991/10,091 s;
- drill locale 2026-12-25 (solo PostgreSQL, nessun S3): 8,806 s backup /
  6,32 s restore con `analysis_jobs=1`.

## RPO e schedulazione

`Dockerfile.backup` include il crontab:

```cron
0 2 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1
```

Quindi l'immagine del servizio backup **contiene uno scheduler giornaliero
alle 02:00** (fuso orario del container); la nota precedente "nessuno scheduler
incluso" era imprecisa e si applica solo all'esecuzione manuale su host senza
container/scheduler esterno.

- **Target RPO: ≤ 24 h** con un backup giornaliero riuscito. L'RPO effettivo
  è l'intervallo dall'ultimo backup valido (fino a 24 h con schedule 02:00)
  più il tempo di rilevare e riparare un run fallito: senza monitoraggio
  l'RPO non è garantito.
- **Alerting non incluso**: `backup.sh` logga in `/var/log/backup.log` ed
  esce con codice diverso da zero in caso di errore, ma non c'è un alert
  automatico. L'operatore deve monitorare log/esito del job, presenza e
  aggiornamento degli archivi/checksum e retention, e programmare restore
  drill periodici; in deployment con scheduler esterno va mantenuta la stessa
  frequenza o una più alta se serve un RPO minore.
- **Non misurato dal drill**: il K6 cross-host espone `rpo_target_seconds:
  86400`, `rpo_seconds: null`, `rpo_definition.measured: false` e
  `rpo_definition.schedule`; misura la finestra di backup e il RTO.
- Host senza container/scheduler: l'operatore deve pianificare `backup.sh`
  (cron/systemd timer) e monitorarne l'esito.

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
  e dal monitoraggio dei fallimenti; nessun alert automatico è incluso.
- La verifica legacy di `restore.sh` controlla il path assoluto registrato nel
  vecchio sidecar: se l'archivio è stato spostato senza rigenerare il sidecar
  e il vecchio path non esiste più, il restore rifiuta il backup (comportamento
  fail-closed).
- Il backup S3 copre solo gli oggetti sotto `OBJECT_STORE_S3_PREFIX`
  (prefisso vuoto rifiutato); versioning, delete marker, object lock e
  lifecycle del bucket restano dell'operatore. Non è un backup incrementale:
  ogni run esporta l'intero prefisso (limite 100.000 oggetti, 1.000 pagine
  di listing).
- Test unit helper: 10 test (`test_object_store_backup.py`) inclusi export/import con fake S3, manifest/checksum, tamper rifiutato prima dell'upload, path/prefisso/bucket errati, HeadObject, validazione env e un errore inatteso del client che non stampa chiavi/segreti.
- DB, file locali e S3 non sono ripristinati in modo atomico: se l'import
  S3 fallisce dopo il restore DB, correggere la causa (env/credenziali/rete)
  e rieseguire `restore.sh` con lo stesso archivio; il manifest e i checksum
  impediscono import parziali da file corrotti.
- Il ripristino DB droppa lo schema `public`: richiede finestra di
  manutenzione e stop del traffico API.
- I file di backup hanno `umask 077`; verificarne i permessi sul filesystem di
  destinazione.

## Verifica rapida operatore

```bash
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
