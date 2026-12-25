# Kraken 5.0 — runbook operativo (K6)

Procedure brevi per operazioni Kraken. Stato e limiti aggiornati al
2026-12-25. Per backup/restore dettagliato vedi
`docs/KRAKEN_BACKUP_RESTORE.md`.

## Upgrade e rollback applicativo

1. Prima dell'upgrade: backup cifrato (DB + config + storage) e verifica
   checksum; conserva l'immagine precedente taggata come rollback.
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
manutenzione (droppa lo schema `public`). Verifica dopo: conteggi tabelle,
`schema_version`, `/api/v1/health`, oggetti campioni e config. RPO dipende
dalla frequenza di backup scelta; RTO del drill minimo: ~6 s.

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
  rimossi dal ciclo retention.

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

## CAPE / analisi dinamica non disponibile

- Se `CAPE_URL`/`DETONATION_ENABLED` non sono configurati o il worker non
  risponde, il profilo dinamico resta `not available`/errore esplicito; il
  triage statico Kraken resta disponibile e non diventa mai `clean`.
- Controlla `GET /api/v1/ops/analysis-capabilities` per la disponibilità
  motori; non impostare URL verso servizi non isolati.
- Il preflight VM `GET /api/v1/ops/runtime/vm-preflight` riporta i requisiti
  mancanti per i profili high-interaction/dinamici (vedi
  `docs/KRAKEN_VM_RUNTIME.md`).

## Profili VM/high-interaction non disponibili

Non simulare il superamento del gate: se il preflight riporta
`available=false` o manca un host KVM provato, i profili ad alta interazione
e la detonazione dinamica restano disabilitati/non supportati. Usa deception
simulata/container a rischio basso e triage statico.

## Log, salute e metriche

- `GET /api/v1/health`, `GET /metrics`, `GET /api/v1/ops/sensors/telemetry`
  (stato nodi, listener, ingest/drop, latenza, last error), log applicativi
  in `LOGS_DIR`.
- Non inserire segreti nei ticket o nei log; i comandi catturati sono redatti
  best-effort e le password sono hash keyed.
