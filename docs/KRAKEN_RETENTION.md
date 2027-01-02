# Kraken 5.0 — Retention, storage e cancellazione (K2)

Documento del perimetro Kraken. Descrive la policy implementata in K2, i
comandi di verifica e i limiti non coperti dai test.

## Aggiornamento verifica 2026-12-29 (worktree `5.0/par-kraken-analysis`, base `7383012`)

- Policy e limiti invariati; nessuna modifica a schema/migrazioni.
- UI allineata al contratto K2: la pagina File Analysis mostra la colonna
  `Expires` (da `expires_at`), un banner con policy/uso/quota/ultimo ciclo da
  `GET /api/v1/ops/storage` e la conferma esplicita di cancellazione
  verificata (`verified=true`); la pagina Report mostra banner e conferma
  verificate. Se lo stato retention non e' leggibile la UI mostra un avviso,
  non zeri o valori inventati.
- Test mirati del 2026-12-29: `test_retention_k2.py` 18,
  `test_retention_job.py` 4, `test_retention.py` 3 verdi (25 passed). Non
  rieseguiti qui i probe reali MinIO/Postgres gia' documentati sotto; il drill
  K6 del 2026-12-29 (sezione in `docs/KRAKEN_BACKUP_RESTORE.md`) copre
  backup/restore DB+file+S3 con MinIO reale.

## Policy

| Area | Dato | Età | Quota | Parametri |
|---|---|---|---|---|
| Eventi | `attack_events` + comandi/credenziali/campioni collegati | 90 giorni | — | `EVENT_RETENTION_DAYS` |
| Evidenza lab | `lab_runs.evidence` (`event_id`/`event_ids`, `session_id`/`session_ids`) | mai eliminata dalla retention eventi | — | — |
| Malware | file in `MALWARE_DIR` | 30 giorni | 5 GiB | `MALWARE_RETENTION_DAYS`, `MALWARE_MAX_TOTAL_BYTES` |
| Analisi file | righe `analysis_jobs` e oggetti (local o S3) | 90 giorni da `created_at` | 5 GiB | `FILE_ANALYSIS_RETENTION_DAYS`, `FILE_ANALYSIS_MAX_TOTAL_BYTES` |
| Upload parziali | file `upload-*` nella root locale dello storage | 24 ore da mtime | — | `FILE_ANALYSIS_UPLOAD_STALE_HOURS` |
| Oggetti orfani analisi | oggetti con chiave API `analysis-<12 hex>/<64 hex>` non referenziati da `analysis_jobs` | oltre `FILE_ANALYSIS_UPLOAD_STALE_HOURS` (mtime locale / LastModified S3) | — | `FILE_ANALYSIS_UPLOAD_STALE_HOURS` |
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
     cancellazione di compensazione (`4575f97`);
   - oggetti orfani: prima della fase quota vengono elencati gli oggetti con
     chiave API (`analysis-<12 hex>/<64 hex>`) in storage locale o S3; quelli
     non referenziati da nessun `analysis_jobs.storage_path` e più vecchi di
     `FILE_ANALYSIS_UPLOAD_STALE_HOURS` vengono cancellati con verifica. Ogni
     cancellazione riuscita scrive audit `retention.analysis_orphan.delete` e
     incrementa `kraken_retention_deleted_total{reason="orphan"}`; un delete
     non verificato mantiene l'oggetto e produce `storage_delete_unverified`,
     audit `retention.error` e incremento `kraken_retention_errors_total`; un
     listing fallito produce `object_list_unavailable:*`, audit
     `retention.error` e non abortisce la fase quota; tutto viene ritentato al
     ciclo successivo. Chiavi legacy o non API non sono toccate;
4. **Upload parziali**: solo backend `local`; rimuove i file `upload-*` più
   vecchi di `FILE_ANALYSIS_UPLOAD_STALE_HOURS`. Con backend S3 il file
   temporaneo `upload-*` viene rimosso subito dopo il trasferimento riuscito
   (`object_store.store_upload`, commit `69e7edf`) e anche su errore o
   cancellazione (`finally` in `store_upload`, commit `26cf138`); la regola
   lifecycle del bucket (`AbortIncompleteMultipartUpload`) resta per i
   multipart interrotti.
5. **Report**: `prune_reports` rimuove report scaduti, voci con id non sicuro
   non vengono toccate (errore `invalid_report_id`), i file `.json` non
   indicizzati (orfani) vengono rimossi per mtime, l'indice è riscritto in modo
   atomico. Un `index.json` illeggibile produce `index_unreadable` e **nessuna**
   cancellazione.

## Audit e metriche

Audit (tabella `audit_logs`, attore `system`):

- `retention.analysis_job.delete` per ogni job rimosso (`reason`: `age`/`quota`,
  `sha256`, `size`, `status` precedente);
- `retention.analysis_orphan.delete` per ogni oggetto orfano rimosso
  (`key`, `size`);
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
- L'endpoint `POST /api/v1/ops/analysis-jobs` accetta file fino a
  `FILE_ANALYSIS_MAX_BYTES` (default 64 MiB): il limite body generico di 64 KiB
  resta per le altre API, mentre per l'upload il middleware consente
  `FILE_ANALYSIS_MAX_BYTES + MAX_BODY_SIZE` e il proxy nginx di sviluppo ha un
  location dedicato da 65m (commit `7b62874`); il parsing multipart avviene
  nell'endpoint dopo auth e rate limit (commit `0454115`) e nginx ha
  `proxy_request_buffering off`; l'upload è rate-limited a
  `RATE_LIMIT_DEFAULT` (default 60/minuto per IP client) e l'analisi
  concorrente è limitata a `FILE_ANALYSIS_MAX_CONCURRENT` (default 2 per
  processo, commit `5f1c309`; executor bounded e update condizionali in
  `a148853`). La quota resta applicata dal ciclo retention orario, non è un
  controllo di ammissione in tempo reale.
- I file `upload-*` interrotti sono quelli lasciati da un crash; un upload
  ancora attivo può essere un file recente e non viene toccato. Con S3 il file
  temporaneo locale viene eliminato dopo upload riuscito e su errore/
  cancellazione; se la cancellazione di compensazione dopo un errore DB
  fallisce, l'oggetto resta orfano e viene recuperato dal ciclo retention
  successivo se ha chiave API e supera la grazia (altrimenti lifecycle del
  bucket o intervento operatore).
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
compensazione quando il commit/audit del job fallisce e che un delete non
verificato mantiene job/oggetto e nessun audit di successo;
`tests/unit/test_upload_cleanup.py` (5 test) verifica la rimozione del file
temporaneo su successo, errore storage, cancellazione e oltre limite;
`tests/unit/test_upload_limits.py` (11 test) verifica upload 64 MiB esatto e
oltre, limite JSON invariato, 60 richieste + 61ª a 429, viewer 403 senza
consumo body, raw ASGI oversized, `Content-Length` malformato, OpenAPI
multipart e `proxy_request_buffering off`;
`tests/unit/test_analysis_concurrency.py` (4 test) verifica il massimo di 2
analisi concorrenti, rilascio su errore, timeout con executor bounded e terzo
job in attesa; `test_analysis_race.py` verifica il delete admin durante
l'analisi; `test_retention_k2.py` (18 test) copre la riconciliazione degli
oggetti orfani locali e S3 con grazia, chiavi non API e job referenziati
preservati, delete S3 non verificato mantenuto con audit/metrica, listing
failure visibile senza abortire la quota, paginazione/filtro `list_objects`,
ciclo completo orfano con metrica `reason="orphan"` e audit. Il rerun MinIO
post-fix `0454115`/`a148853` è exit 0 (upload, delete verificato, retention,
failure isolation, cleanup pulito, stack 24→24).
