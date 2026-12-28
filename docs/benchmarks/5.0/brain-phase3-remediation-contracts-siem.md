# Brain 5.0 fase 3 — contratti, remediation verificata, SIEM e limiti GA

Stato: 2026-12-25, branch `feat/brain`, worktree locale. Nessun push, merge,
tag o deploy. Ambito esclusivamente `aegis-brain`, test e documentazione:
nessuna modifica a frontend, sensori/agenti, Kraken o migrazioni DB.

Commit locali di questa fase (sopra `532eda3`):

- `51318d4` — `fix(brain): cut false positives in anomaly, flow and UEBA detections`
- `bcdd014` — `feat(brain): add SentinelX provenance and reliable SIEM ingestion`
- `6b2a642` — `feat(brain): record alert disposition and verified remediation lifecycle`
- `fee827b` — `fix(brain): define auth/me rate-limit contract and remove Redis warnings`

Questo documento registra solo cio' che e' stato eseguito e misurato su DB,
Redis e uvicorn disposable (`brainv5-verify-pg`, `brainv5-verify-redis`).
Non e' una dichiarazione di accuratezza produttiva ne' di GA.

## 1. Contratto 429 su `GET /api/v1/auth/me`

Comportamento verificato (contratto completo in `docs/API_CONTRACTS_5.0.md`):

- limite `300/minute` per IP (`AUTH_ME_RATE_LIMIT`), applicato con slowapi;
- su `200` e `429`: `X-RateLimit-Limit: 300`, `X-RateLimit-Remaining`,
  `X-RateLimit-Reset` epoch Unix;
- `Retry-After` intero `>= 1` **solo** su `429`;
- corpo `429` = `{"error": ..., "detail": ...}`: `detail` allinea a C1,
  `error` resta additivo per i client esistenti;
- `429` e' throttling transitorio, non logout; `401` resta l'unico stato di
  sessione non valida. Il client non deve cancellare la sessione su `429`.

Evidenza live finale (`raw/brain-phase3-auth-me-429-live-2026-12-25.json`,
uvicorn disposable con DB `aegis_e2e_test`): login `200`; 305 richieste a
`/auth/me` -> 300 `200` e 5 `429`; primo `429` alla richiesta 301 con
`X-RateLimit-Limit: 300`, `Remaining: 0`, `Reset` epoch,
`Retry-After: 58` e corpo con `error` + `detail`; subito dopo il `429`,
`GET /auth/config` ha risposto `200` e un token non valido ha ricevuto `401`.

Test automatici: `tests/test_rate_limit_headers.py` (2 test unit) e
`tests/integration/test_auth.py::TestAuth::test_auth_me_rate_limit_contract_headers`;
eseguiti nella suite completa verde.

## 2. Disposition, resolve e remediation verificata (solo Brain-side)

Implementato e testato senza eseguire comandi su host condivisi o reali:

- **Disposition** (`alert_lifecycle.py`, `api/v1/telemetry.py`): stato
  append-only in `AuditLog` con attore, motivazione, timestamp, evidenza e
  audit delle correzioni; revisione ottimistica, idempotenza e redazione;
  richiede permesso `triage`; la disposition non modifica `is_resolved`, non
  crea suppression e non chiude l'alert.
- **Resolve**: blocco `409` se una remediation collegata non e' verificata
  (`ok|success|verified`); gli stati `queued/completed/executed/failed/rolled_back/expired`
  non chiudono alert o incidente. Chiusura incidente con lo stesso requisito.
- **Remediation**: `delivery_id` generato dal chiamante e persistito su Redis
  (`aegis:commands:delivery:{id}`, TTL 7 giorni); `eradicate` splittato per
  sotto-comando con stato aggregato `failed`/`queued`; webhook `2xx` ->
  `verified`, altrimenti `failed`; auto-remediation con azione sconosciuta ->
  `unsupported`, enqueue fallito -> `failed`, riuscito -> `queued`; ACK con
  `delivery_id` aggiorna solo la riga mappata (fallback euristica alert+agente
  con audit `previous_status`/`matched_by`).
- **Limite**: apply/rollback su target Windows/Linux reali, multi-worker e
  comandi distruttivi non eseguiti; sono verificati solo stato Brain, mapping
  ACK e target simulati/disposable.

Test: `tests/test_remediation_truth.py` (8 test), `tests/test_alert_resolve_truth.py`,
`tests/integration/test_alert_disposition.py`, `tests/test_alert_policy.py`;
tutti verdi nella suite completa.

## 3. Detection e falsi positivi

Il corpus lab `docs/benchmarks/5.0/corpus/lab-v1` ha
`provenance.kind = "lab-generated"` e `production_claim = false`. I tre split
(training, validation, regression) hanno passato `--enforce` (exit 0) con gli
stessi numeri:

| Split | Campioni | TP | FN | FP | TN | Recall | FPR | Precision | FP/host-day |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| training | 240 | 120 | 0 | 6 | 114 | 1.0 | 0.05 | 0.9524 | 0.0857 |
| validation | 240 | 120 | 0 | 6 | 114 | 1.0 | 0.05 | 0.9524 | 0.0857 |
| regression | 240 | 120 | 0 | 6 | 114 | 1.0 | 0.05 | 0.9524 | 0.0857 |

Raw: `raw/brain-phase3-detection-lab-{training,validation,regression}-2026-12-25.json`.

Questi numeri sono **solo lab**: non sono un claim di accuratezza GA e non
coprono traffico operativo reale. Il gate anti-FP GA resta aperto: manca un
corpus operativo etichettato e autorizzato, con copertura famiglie e
baseline/delta precision/recall/FP per regola/fonte/OS con intervalli di
confidenza. Il raw storico su campioni esterni reali resta con recall 0.0705
(< 0.95). Non sono state introdotte suppression generiche.

## 4. SentinelX/OSINT

Provenienza, freshness/TTL, stato provider, fallback e gestione errori sono
documentati in `docs/SENTINELX_OSINT.md` e coperti da
`tests/test_sentinelx_osint_provenance.py` (verde in suite). Nessuna chiamata a
provider esterni, nessuna credenziale o quota usata: i provider reali restano
non verificati live e il relativo gate resta aperto.

## 5. SIEM e ingest — carico, lag, dedup, drop, health, retention

Tutto misurato su uvicorn + Postgres + Redis disposable, con
`RETENTION_ENABLED=false` per controllare la purge manualmente.
Raw: `raw/brain-phase3-siem-load-2026-12-25.json`,
`raw/brain-phase3-listener-limits-2026-12-25.json`,
`raw/brain-phase3-retention-2026-12-25.json`.

- **HTTP load**: 30 richieste x 100 eventi = 3000 inviati; accepted 3000,
  stored 3000, duplicates 0, alerts 0; latenza p50 105.6 ms, p95 231.1 ms,
  p99 247.1 ms; durata 3.698 s.
- **Dedup**: replay identico di 100 eventi -> accepted 100, stored 0,
  duplicates 100, alerts 0.
- **Syslog UDP/TCP**: 3000 UDP + 100 TCP -> listener
  `received=3100, stored=3100, dropped=0, rate_limited=0, errors=0,
  syslog_rows=3100`; visibilita' in DB 3.549 s; lag DB avg 0.132 s,
  p95 0.206 s, max 0.257 s; 3100 righe syslog.
- **Stats**: `/api/v1/ingest/stats` -> 6100 eventi (3000 HTTP + 3100 syslog),
  severita' INFO 6100, Sigma 26/26, correlation 10/10.
- **Limiti ingest HTTP**: 600 `200` consecutivi, `429` alla richiesta 601 con
  `Retry-After: 30`, `X-RateLimit-Limit: 600`, `Remaining: 0`, `Reset` epoch.
- **Limiti listener**: rate limit 20/min + 100 datagrammi ->
  `received=100, rate_limited=80, dropped=80, stored=20`; coda ridotta a 2 +
  50 datagrammi -> `received=50, dropped=46, stored=4`; righe di probe
  ripulite (0 residue).
- **Retention**: preview `siem_events=2, syslog=1`; dry-run purged 0; lease
  Redis occupato -> `_scheduled_purge_once`=`skipped`; purge confermata con
  partizione vecchia + righe flat/syslog: DROP partizione e DELETE flat nella
  stessa esecuzione; recenti mantenuti; audit `retention_purge` username
  `system`; seconda purge idempotente 0. Dopo il fix di
  `siem_store.purge_expired` (DELETE sempre eseguito anche dopo DROP
  partizione): `siem_old_part=0, siem_old_flat=0, siem_recent=1, syslog_old=0,
  syslog_recent=1, partition_exists_after=false`.
- **Test retention**: `tests/integration/test_retention_siem.py` -> 3 passed;
  `tests/test_siem_reliability.py` e `tests/integration/test_siem_ingest.py`
  verdi in suite.

Limiti: carico e lag misurati su singolo processo/host disposable, non su
scala produzione o soak; UDP resta best-effort per natura; lo scheduler
automatico di retention non era attivo durante il test.

## 6. Suite completa, test skipped e warning

Comando finale (disposable `aegis_test` + Redis 26379, `REQUIRE_INTEGRATION=1`,
`pytest tests -q --no-cov -rs`):

- **1161 passed, 8 skipped, 24 warnings in 148.58s**, exit 0.
- Raw: `raw/brain-phase3-full-suite-2026-12-25.txt`.
- Il primo run completo (`raw/brain-phase3-full-suite-first-run-2026-12-25.txt`)
  ebbe 1 failed, 1160 passed, 8 skipped, 25 warnings: il test
  `test_blacklist_fails_closed_when_redis_write_fails` monkeypatchava solo
  `setex` mentre il codice usa `SET EX`; aggiornato per simulare il fallimento
  di entrambi. I run intermedi con DB condiviso da processi pytest concorrenti
  non sono evidenza valida e non sono stati conservati; il raw finale e' un
  run isolato.
- **8 skipped** (non contati come passati): 4 per `yara-python is unavailable`
  (`tests/test_fim_yara.py:16,27,38`, `tests/test_yara_feed.py:165`) e 4 per
  `dnsmasq binary not installed in this environment`
  (`tests/test_policy_dnsmasq.py:102,165`, `tests/test_policy_validation.py:139`,
  `tests/test_policy_api.py:137`). `yara` non e' installato nel venv e
  `dnsmasq` non e' disponibile su Windows; quei percorsi restano non verificati
  in questo ambiente.
- **Warning (24, tutti di terze parti o di test)**:
  - 21 `slowapi/extension.py:720` (`asyncio.iscoroutinefunction` deprecato in
    Python 3.16), di cui 20 all'import del pacchetto e 1 sul modulo di test
    `tests/test_rate_limit_headers.py`;
  - 1 `fastapi/testclient.py:1` (`StarletteDeprecationWarning` httpx);
  - 1 `PyJWT` `InsecureKeyLengthWarning` nel test con chiave corta;
  - 1 `passlib/handlers/argon2.py` deprecazione `argon2.__version__`.
  - Le warning `setex` nel codice Brain sono state rimosse con
    `set_with_expiry`; la `RuntimeWarning` di coroutine Redis mai attesa in
    `rate_guard` e' stata eliminata con il controllo del loop sincrono e
    verificata con uno script dedicato (nessuna `RuntimeWarning` ne'
    `DeprecationWarning`). Restano solo le warning sopra, non bloccanti.

`ruff check` su tutti i file Python modificati/nuovi -> exit 0;
`git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok.

## 7. Gate aperti e cio' che impedisce la GA

Brain-side:

1. **Accuratezza/anti-FP GA**: nessun corpus operativo etichettato e
   autorizzato, con copertura famiglie e soglie GA; i risultati lab non
   sostituiscono il corpus reale e il raw esterno ha recall 0.0705 < 0.95.
2. **Provider OSINT reali**: credenziali/quota non autorizzate, quindi
   nessuna verifica live di freshness/errore provider reale.
3. **Remediation su host reali e multi-worker**: apply/rollback/effetti su
   target Windows/Linux e multi-worker non provati (richiedono host/consenso);
   i playbook attivi con azioni high/critical non hanno un gate di approvazione
   per-azione: rischio residuo da decisione di prodotto.
4. **Scala e soak SIEM**: misure su singolo host/processo disposable, non
   scala produzione ne' soak multi-giorno; UDP e' best-effort.
5. **Test non eseguiti in questo ambiente**: 8 skipped dipendenti da
   `yara-python`/`dnsmasq`; non vanno conteggiati come passati.

Fuori perimetro Brain (non verificato qui, resta gate di release Aegis 5.0):
UI Ember (incluso consumo del contratto 429/disposition/remediation), corsia
sensori/agenti, Kraken e i gate di release tracciati in `docs/PLAN_5.0/STATUS.md`
(es. soak/K8s e validazioni di altri workstream). Nessuna dichiarazione di GA
complessiva.

## 8. Contratti per Ember e sensori

Pubblicati in `docs/API_CONTRACTS_5.0.md` senza modificare codice UI o
sensori:

- `GET /api/v1/auth/me`: 200/401/429, header rate-limit, `Retry-After` solo
  su 429, corpo 429 con `error`+`detail`, semantica "429 non e' logout".
- Disposition: `GET/PATCH /api/v1/telemetry/alerts/{id}/disposition`,
  permessi (`read` per lettura, `triage` per scrittura), `403/404/409`,
  revisione ottimistica, campi evidenza/redazione e audit.
- Alert/incidenti: campi additivi `disposition`, blocco resolve `409` senza
  remediation verificata, remediation e ACK con `delivery_id`.
- SIEM/ingest: endpoint, limiti (5000 eventi/richiesta, `raw` 8192 caratteri,
  rate limit 600/min), dedup, health, stats e campi di osservabilita'.
- SentinelX/OSINT: provenienza, freshness, stato provider, verdict, errori
  sicuri e fallback.
- Compatibilita': solo campi/endpoint additivi (C1), nessuna migrazione (C4),
  nessun campo obbligatorio nuovo nelle request esistenti.

## 9. Cleanup

Le risorse temporanee create per questa fase (container `brainv5-verify-pg`,
`brainv5-verify-redis`, rete `brainv5-verify-net`, script/raw temporanei in
`/tmp`) sono state rimosse a fine lavoro; lo stack attivo `aegis-*` su
`http://127.0.0.1:13000` e i dati condivisi non sono stati toccati.
