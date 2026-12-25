# Kraken 5.0 — backup, restore e drill (K6)

Data prova: 2026-12-25. Script: `services/kraken/scripts/backup.sh`,
`services/kraken/scripts/restore.sh`, harness
`services/kraken/scripts/k6_backup_restore_drill.py`.

## Cosa entra nel backup

1. **Database PostgreSQL** (`pg_dump --no-owner --no-acl | gzip`) cifrato con
   GPG simmetrico AES256 → `kraken_backup_<timestamp>.sql.gz.gpg` + `.sha256`.
2. **Configurazione** (`.env`, `data`, `reports`, `plugins` se presenti in
   `APP_DIR`) in tar.gz cifrato → `kraken_config_<timestamp>.tar.gz.gpg` +
   `.sha256`.
3. **Storage campioni/oggetti esterni** (`FILE_ANALYSIS_STORAGE_DIR`,
   `MALWARE_DIR`) quando sono fuori da `APP_DIR/data`: tar.gz cifrato con
   entry `storage/<basename>/...` → `kraken_storage_<timestamp>.tar.gz.gpg` +
   `.sha256`. Se sono dentro `APP_DIR/data` sono già nell'archivio
   configurazione.
4. **Redis** non è incluso: contiene solo blacklist token, refresh/SSO `jti`
   monouso e contatori con TTL; è ricostruibile vuoto senza perdita di dati
   applicativi.

La passphrase sta in un file separato (`BACKUP_PASSPHRASE_FILE`, permessi
0400, fuori da `BACKUP_DIR`); non viene mai scritta nel bundle cifrato né
stampata nei log. La retention dei backup è `BACKUP_RETENTION_DAYS`
(default 30) per `.gpg` e `.sha256`.

## Modalità container e restore

- `BACKUP_DB_CONTAINER=<container>`: esegue `pg_dump` dentro un container
  PostgreSQL attivo (`docker exec`), utile se l'host non ha `pg_dump`.
- `RESTORE_DB_CONTAINER=<container>`: esegue `psql` dentro il container per
  drop schema, restore e verifica.
- `restore.sh [--yes] [--files <archive.tar.gz.gpg>]... <backup.sql.gz.gpg>`:
  verifica `sha256sum -c`, decifra, droppa e ricrea lo schema `public`,
  ripristina il dump con `psql -v ON_ERROR_STOP=1`, poi estrae gli archivi
  file in `RESTORE_APP_DIR`. `--yes` o `RESTORE_YES=1` saltano la conferma
  interattiva (per drill/automazione).
- Su Git Bash/MSYS i path Windows sono convertiti con `cygpath` per `tar`
  (evita che `C:` sia letto come host remoto); su Linux il comportamento è
  invariato.

## Esito del drill reale

Eseguito con PostgreSQL 16 in container isolato (vedi
`docs/KRAKEN_REAL_INTEGRATION.md`):

- backup: 8,806 s; archivi DB 4.245 byte, config 394 byte, storage 269 byte;
  nessun marker in chiaro; checksum ok;
- restore: 6,32 s; conteggi righe identici (`users=1`, `attack_events=1`,
  `attack_commands=1`, `analysis_jobs=1`), schema `0009`, health query ok,
  SHA-256 di malware e oggetto ripristinati, `.env` e report ripristinati;
- RTO misurato: 6,32 s (disposable locale, dataset minimo; non è un RTO di
  produzione con storage grande).
- RPO: **dichiarato, non misurato**. Dipende dalla frequenza con cui
  l'operatore lancia il backup; non esiste uno scheduler incluso. Un RPO
  tipico dichiarabile è l'intervallo tra backup pianificati (es. 24 h), da
  fissare in runbook di deployment.

## Limiti e rischi

- Il backup contiene `.env` (quindi segreti applicativi) ma è cifrato con
  GPG AES256; la passphrase deve stare in un secret manager/file separato e
  ruotabile. Senza passphrase il backup non è recuperabile.
- Il drill non copre volumi grandi, S3/MinIO (bloccato in questo ambiente) né
  restore su host diverso in produzione.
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

# Restore DB + configurazione + storage
BACKUP_PASSPHRASE_FILE=/run/secrets/backup_passphrase DB_PASSWORD=... \
bash scripts/restore.sh --yes \
  --files /backups/kraken_config_<ts>.tar.gz.gpg \
  --files /backups/kraken_storage_<ts>.tar.gz.gpg \
  /backups/kraken_backup_<ts>.sql.gz.gpg
```
