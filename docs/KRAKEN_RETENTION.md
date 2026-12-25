# Kraken 5.0 — Retention, storage e cancellazione (K2)

Documento del perimetro Kraken. Descrive la policy implementata in K2, i
comandi di verifica e i limiti non coperti dai test.

## Policy

| Area | Dato | Età | Quota | Parametri |
|---|---|---|---|---|
| Eventi | `attack_events` + comandi/credenziali/campioni collegati | 90 giorni | — | `EVENT_RETENTION_DAYS` |
| Evidenza lab | `lab_runs.evidence` (`event_id`/`event_ids`, `session_id`/`session_ids`) | mai eliminata dalla retention eventi | — | — |
| Malware | file in `MALWARE_DIR` | 30 giorni | 5 GiB | `MALWARE_RETENTION_DAYS`, `MALWARE_MAX_TOTAL_BYTES` |
| Analisi file | righe `analysis_jobs` e oggetti (local o S3) | 90 giorni da `created_at` | 5 GiB | `FILE_ANALYSIS_RETENTION_DAYS`, `FILE_ANALYSIS_MAX_TOTAL_BYTES` |
| Upload parziali | file `upload-*` nella root locale dello storage | 24 ore da mtime | — | `FILE_ANALYSIS_UPLOAD_STALE_HOURS` |
| Report | file `REPORTS_DIR/<id>.json` e voci in `index.json` | 90 giorni da `created_at` (o mtime per file orfani) | — | `REPORT_RETENTION_DAYS` |

Tutte le soglie sono configurabili via ambiente (`.env.example`,
`docker-compose.yml`). Il worker di retention parte nel lifespan FastAPI e gira
all'avvio e ogni `RETENTION_INTERVAL_S` (default 3600); `RETENTION_ENABLED=false`
lo disattiva.

Storage degli oggetti di analisi:

- `OBJECT_STORE_BACKEND=local`: directory `FILE_ANALYSIS_STORAGE_DIR` oppure
  `DATA_DIR/samples`;
- `OBJECT_STORE_BACKEND=s3`: bucket/prefix `OBJECT_STORE_S3_BUCKET` /
  `OBJECT_STORE_S3_PREFIX` (endpoint S3-compatibile supportato).

## Come funziona il ciclo

`app/services/retention.py::run_retention_cycle` esegue aree indipendenti; un
errore in un'area non ferma le altre e resta nel report e nelle metriche:

1. **Eventi**: `enforce_event_retention` (invariato, protegge l'evidenza lab).
2. **Malware**: `prune_malware` (età, poi quota sul più vecchio).
3. **Analisi file**: `enforce_analysis_retention`
   - età: job con `created_at` più vecchio della soglia vengono eliminati solo
     dopo cancellazione **verificata** dell'oggetto;
   - quota: se l'uso supera `FILE_ANALYSIS_MAX_TOTAL_BYTES`, i job più vecchi
     vengono eliminati fino a rientrare nella quota;
   - job `queued`/`running` recenti (entro la finestra di retention) sono
     saltati e riportati in `protected_running`; un job `running` più vecchio
     della soglia di retention è considerato stale (la lease del worker è di
     minuti) e viene archiviato per età;
   - oggetto mancante: la cancellazione è idempotente, il job viene rimosso;
   - errore storage o cancellazione non verificata: il job resta, il ciclo
     riporta l'errore, registra audit `retention.error` e incrementa il
     contatore errori; il ciclo successivo riprova;
      - se l'uso non è leggibile (storage non disponibile) la fase quota viene
   saltata con errore `usage_unavailable` visibile;
   - se audit o commit DB del job falliscono dopo il salvataggio dell'oggetto,
     `ops.create_analysis_job` esegue rollback e cancella l'oggetto con
     cancellazione di compensazione (`4575f97`).
4. **Upload parziali**: solo backend `local`; rimuove i file `upload-*` più
   vecchi di `FILE_ANALYSIS_UPLOAD_STALE_HOURS`. Con backend S3 il file
   temporaneo `upload-*` viene rimosso subito dopo il trasferimento riuscito
   (`object_store.store_upload`, commit `69e7edf`); la regola lifecycle del
   bucket (`AbortIncompleteMultipartUpload`) resta per i multipart interrotti.
5. **Report**: `prune_reports` rimuove report scaduti, voci con id non sicuro
   non vengono toccate (errore `invalid_report_id`), i file `.json` non
   indicizzati (orfani) vengono rimossi per mtime, l'indice è riscritto in modo
   atomico. Un `index.json` illeggibile produce `index_unreadable` e **nessuna**
   cancellazione.

## Audit e metriche

Audit (tabella `audit_logs`, attore `system`):

- `retention.analysis_job.delete` per ogni job rimosso (`reason`: `age`/`quota`,
  `sha256`, `size`, `status` precedente);
- `retention.malware.delete`, `retention.report.delete`,
  `retention.partial_upload.delete` come riepilogo del ciclo;
- `retention.error` per ogni errore di fase o di job.

Metriche Prometheus (`app/core/metrics.py`):

- `kraken_samples_storage_bytes{area}` e `kraken_samples_quota_bytes{area}`;
- `kraken_retention_deleted_total{area,reason}`;
- `kraken_retention_errors_total{area,reason}`;
- `kraken_retention_last_run_timestamp_seconds`.

Le label usano solo insiemi chiusi di valori.

## Visibilità

- `GET /api/v1/ops/storage` (permesso `ops:read`, quindi anche `viewer`):
  policy attiva, uso/quota malware e file-analysis, numero job, prossima
  scadenza, stato ultimo ciclo ed errori. Senza autenticazione risponde 401.
- `GET /api/v1/ops/analysis-jobs` include `expires_at` per ogni job.
- `GET /api/v1/ops/reports` include `expires_at` (ricalcolato per i report
  creati prima di K2).
- `DELETE /api/v1/ops/analysis-jobs/{job_id}` e
  `DELETE /api/v1/ops/reports/{id}` restituiscono `verified: true/false`; la UI
  mostra la conferma di cancellazione verificata e un banner con storage,
  quota, ultimo ciclo ed errori di retention.
- La tabella job mostra la colonna `Expires`; gli elenchi report mostrano
  `Expires`.

## Limiti dichiarati

- `_secure_unlink` sovrascrive prima di cancellare, ma su SSD, filesystem
  CoW (btrfs/ZFS), snapshot, backup o volumi replicati la cancellazione fisica
  non è garantita.
- S3: `DeleteObject` verificato con `HeadObject` (404/NoSuchKey = riuscito);
  versioning, delete marker, object lock e repliche non vengono rimossi
  dall'applicazione. Per questo servono regole lifecycle/versioning del bucket,
  documentate come responsabilità dell'operatore. La quota S3 è calcolata
  sommando `ListObjectsV2` sotto il prefix configurato (massimo 1000 pagine,
  oltre → `ObjectStoreError`).
- La quota file-analysis include la root dello storage locale (quindi anche
  eventuali `upload-*` in corso); con S3 include gli oggetti sotto il prefix.
- I file `upload-*` interrotti sono quelli lasciati da un crash; un upload
  ancora attivo può essere un file recente e non viene toccato. Con S3 il file
  temporaneo locale viene eliminato dopo upload riuscito; se la cancellazione
  di compensazione dopo un errore DB fallisce, l'oggetto può restare orfano e
  va rimosso con lifecycle del bucket o intervento operatore.
- I test unitari usano SQLite temporaneo e un client S3 finto
  (`_FakeS3Client`). Le prove reali separate sono in
  `docs/KRAKEN_REAL_INTEGRATION.md`: PostgreSQL/Redis reali (K2/K3), MinIO
  reale con upload/delete/retention/failure isolation (sezione 1b) e browser
  Edge standalone (sezione 4). Restano non provati: versioning/object lock,
  quota S3 su milioni di oggetti, storage grande ed evidenza fisica SSD/CoW.
- La retention non ruota `audit_logs` (nessuna policy in K2).

## Test

```
cd services/kraken
python -m pytest tests/unit/test_retention_k2.py -q --no-cov
python -m pytest tests/unit -q --no-cov
python -m pytest tests/integration -q --no-cov
```

`tests/unit/test_retention_k2.py` copre: soglie età/ quota (== quota nessuna
cancellazione, sopra quota cancellazione dal più vecchio), protezione job
running recente e archiviazione job running stale, idempotenza, campione
mancante, cancellazione non verificata ed eccezioni storage con job mantenuto
e metriche/audit, prune report (età, orfani, index corrotto, id non sicuro),
upload parziali, S3 finto (usage paginato/prefix, delete 404 vs esistente vs
AccessDenied, job con ref S3), ciclo completo con audit/metriche/storage_status,
endpoint `/ops/storage` (401 senza auth, 200 per viewer), `expires_at` su job e
report. `tests/unit/test_file_analysis.py::test_s3_upload_cleans_local_temp_file`
verifica la rimozione del file temporaneo dopo upload S3;
`tests/unit/test_ops_upload_cleanup.py` verifica la cancellazione di
compensazione quando il commit/audit del job fallisce.
