# Kraken 5.0 — backup, restore e drill (K6)

Data prova: 2026-12-26 (ultimo rerun con MinIO: `kraken-k6drill-b52d046f-*`). Script: `services/kraken/scripts/backup.sh`,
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
  verifica `sha256sum -c`, decifra, droppa e ricrea lo schema `public`,
  ripristina il dump con `psql -v ON_ERROR_STOP=1`, poi estrae gli archivi
  file in `RESTORE_APP_DIR`. Un archivio con nome `kraken_s3_*.tar.gz.gpg`
  viene invece estratto in una directory temporanea e importato in S3 con
  `object_store_backup.py`; richiede `OBJECT_STORE_BACKEND=s3` e le stesse
  variabili `OBJECT_STORE_S3_*` usate dal backup (bucket e prefisso devono
  coincidere con il manifest, altrimenti l'import fallisce senza caricare
  nulla). `--yes` o `RESTORE_YES=1` saltano la conferma interattiva (per
  drill/automazione).
- Su Git Bash/MSYS i path Windows sono convertiti con `cygpath` per `tar`
  (evita che `C:` sia letto come host remoto); su Linux il comportamento è
  invariato.

## Esito del drill reale

Eseguito il 2026-12-26 con PostgreSQL 16 e MinIO (S3 reale, `elestio/minio:latest`)
in container isolati (vedi `docs/KRAKEN_REAL_INTEGRATION.md`):

- backup: 16,994 s (rerun 2026-12-26 con controllo segreti nei log; run
  precedente 14,753 s); quattro archivi cifrati: DB 4.299 byte, config 395
  byte, storage locale 270 byte, S3 565 byte (manifest + 1 oggetto da 27
  byte); nessun marker in chiaro (SQL, contenuti, passphrase, `SECRET_KEY`,
  password MinIO); checksum ok; passphrase e password MinIO assenti da
  stdout/stderr di `backup.sh` e `restore.sh` (`secrets_in_logs=false`,
  asserzioni nello script K6);
- distruzione reale di stato DB (righe delete), file locali e oggetto S3
  (bucket verificato vuoto) prima del restore;
- restore: 11,844 s (rerun 2026-12-26; run precedente 11,036 s); conteggi identici prima/dopo (`users=1`,
  `attack_events=1`, `attack_commands=1`, `analysis_jobs=2`), schema `0009`,
  health query ok, comando ripristinato `id`, SHA-256 di malware e oggetto
  locale ripristinati, `.env` e report ripristinati;
- oggetto S3 ripristinato con la stessa chiave
  `kraken-samples/k6-s3-job/dddd...`, 27 byte, SHA-256 uguale, `HeadObject`
  27 byte, riga `analysis_jobs` S3 e `storage_path` ripristinati; un solo
  oggetto nel prefisso dopo il restore;
- pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`; stack
  condiviso 22 container prima e 22 dopo (`unchanged=true`); immagine MinIO
  rimossa dopo il run.
- storico: il drill locale del 2026-12-25 (solo PostgreSQL, nessun S3) era
  8,806 s backup / 6,32 s restore con `analysis_jobs=1`; il primo run
  2026-12-26 con MinIO era 14,991 s backup / 10,091 s restore; il run finale
  del mattino era 14,753 s backup / 11,036 s restore.
- RTO misurato: 11,844 s ultimo rerun (11,036 s run precedente; disposable
  locale, dataset minimo; non è un RTO di produzione con storage grande).
- RPO: **dichiarato, non misurato**. Dipende dalla frequenza con cui
  l'operatore lancia il backup; non esiste uno scheduler incluso. Un RPO
  tipico dichiarabile è l'intervallo tra backup pianificati (es. 24 h), da
  fissare in runbook di deployment.

## Limiti e rischi

- Il backup contiene `.env` (quindi segreti applicativi) ma è cifrato con
  GPG AES256; la passphrase deve stare in un secret manager/file separato e
  ruotabile. Senza passphrase il backup non è recuperabile.
- Il drill non copre volumi grandi né restore su host diverso in
  produzione; S3/MinIO è coperto dal 2026-12-26 con un oggetto e un prefisso
  dedicati.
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
bash scripts/restore.sh --yes \
  --files /backups/kraken_config_<ts>.tar.gz.gpg \
  --files /backups/kraken_storage_<ts>.tar.gz.gpg \
  --files /backups/kraken_s3_<ts>.tar.gz.gpg \
  /backups/kraken_backup_<ts>.sql.gz.gpg
```
