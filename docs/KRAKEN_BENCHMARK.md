# Kraken 5.0 — benchmark Kraken-on, workload tier e capacità (K7)

Data prova: 2026-12-25. Commit runtime misurato: `f1da2eb` (branch
`feat/kraken`, worktree `../aegis-wt-kraken`; include i fix `0454115`,
`a148853`, `ca1965a`, `00cc4e8`, `98d956d` e la fase concorrente aggiunta
allo script in `f1da2eb`). Macchina: Windows 11 (10.0.26300), Python 3.15.2,
16 CPU logiche, 33.811.169.280 byte di RAM, 354.580.185.088 byte liberi.
Ambito: Kraken standalone su host singolo con dipendenze reali isolate
(PostgreSQL 16 e Redis 7 in container dedicati, API uvicorn e runner sensori
reali in processi host). Non è un benchmark Kubernetes/HA.

Run precedente di riferimento: commit `4516fd2` (numeri storici riportati in
fondo). I fix recenti non hanno richiesto modifiche al workload T1; è stata
aggiunta una fase di upload concorrenti per misurare il limite di 2 analisi
per processo su HTTP reale.

## Workload tier Kraken

Queste soglie sono di Kraken, non di Aegis. Il target Aegis 100 host /
5.000 eventi/s non si applica a Kraken e non va attribuito a Kraken: Kraken
non è l'ingestore di flotta e non riceve quel carico. Portare Kraken a
5.000 eventi/s non è un requisito GA; se in futuro sarà richiesto, servirà un
nuovo workload documentato, infrastruttura dedicata e un benchmark misurato,
senza riusare numeri Aegis.

| Tier | Profilo | Carico | Soglie di accettazione | Stato |
|---|---|---|---|---|
| **T0** | Idle / smoke single-node | sole probe di health, nessun ingest | health p95 < 50 ms, 0 errori, 0 risposte 5xx, RSS API < 300 MB | **PASS misurato** |
| **T1** | Community / piccolo team, single-node Compose | steady 20–40 eventi/s per 8 s; burst ≥100 richieste con concorrenza 40; recovery 20 eventi/s per 3 s; sensori SSH/HTTP reali; 4 job triage C++ sequenziali + 4 upload concorrenti con limite worker 2 | steady 0 errori e p95 < 500 ms; burst 0 errori e nessuna perdita silenziosa; recovery 0 errori e p95 < 200 ms; sensori in DB/telemetria con drop 0; 4/4 report `complete`; 4/4 upload concorrenti 202 e completati | **PASS misurato** su host singolo |
| **T2+** | Oltre T1: carico sostenuto > 40 eventi/s, Compose containerizzato, multi-host, HA/K8s | non definito | richiede benchmark dedicato prima di qualsiasi soglia | **non provato / blocked** |

T1 è una baseline su un host Windows con dipendenze reali; non prova HA,
failover, Kubernetes, VM/high-interaction né altri host. Un carico oltre T1
richiede un nuovo benchmark e una nuova dichiarazione di soglie.

## Soglie dichiarate e risultati T0/T1 (run `f1da2eb`)

| Profilo | Soglia dichiarata | Esito |
|---|---|---|
| Idle | Health p95 < 50 ms, errore 0, RSS API < 300 MB | **Pass** (p95 8,25 ms, CPU 0%, RSS 139,30 MB) |
| Steady community/piccolo team | 20–40 eventi/s per 8 s, errore 0, p95 < 500 ms | **Pass** (39,90 rps, errore 0, p95 148,11 ms) |
| Burst | 100+ richieste con concorrenza 40, errore 0, nessuna perdita silenziosa | **Pass** (120 richieste, 0 errori, latenza elevata attesa) |
| Recovery | Ritorno a 20 eventi/s con errore 0 e p95 < 200 ms | **Pass** (19,90 rps, errore 0, p95 113,28 ms) |
| Sensori reali | SSH e HTTP reali arrivano in DB e telemetria; drop 0 | **Pass** (3 SSH + 5 HTTP, drop 0) |
| Analisi reale | Upload C++ calcolatrice → worker → report `complete` / `no_indicators_in_declared_checks` / SHA-256 corretto | **Pass** (4/4 job sequenziali) |
| Upload concorrenti | 4 upload paralleli con `FILE_ANALYSIS_MAX_CONCURRENT=2`: tutti 202 e completati, 0 errori | **Pass** (wall 0,285 s; 4/4 `completed`) |
| Limiti unitari | Upload 64 MiB, rate limit 60/min, timeout che non supera 2 thread/analisi | **Pass** nei test unitari/ASGI dedicati, non nel carico T1 |

Le soglie valgono per il profilo community/piccolo team su un singolo nodo
Compose. Non esiste claim di throughput 5.000 eventi/s né di HA.

## Workload e comando

`python scripts/benchmark_kraken.py` (da `services/kraken`, immagine locale
`postgres:16-alpine` e `redis:7-alpine`, rete/volume/container con token e
label `kraken.test=<token>`, porte host solo loopback effimere):

- evento ingest: `POST /api/v1/events/ingest` con 1 credenziale (hash bcrypt
  cost 12) e 5 comandi (uno con segreto, uno con URL e password);
- steady: 40 rps per 8 s, 8 worker;
- burst: 120 richieste, concorrenza 40;
- recovery: 20 rps per 3 s, 4 worker;
- sensori: processo `honeypot.runner` reale con profilo temporaneo `bench-web`
  (listener SSH e HTTP su porte effimere), 5 connessioni HTTP e 3 SSH reali;
- analisi sequenziali: 4 upload reali di `calculator.cpp` via
  `POST /api/v1/ops/analysis-jobs` con polling fino a completamento;
- upload concorrenti: 4 richieste parallele di `calculator.cpp` con
  `FILE_ANALYSIS_MAX_CONCURRENT=2`, polling fino a completamento;
- sovrascrittura trasparente: `RATE_LIMIT_DEFAULT=1000000/minute` e
  `RATE_LIMIT_INGEST=1000000/minute` per isolare il throughput T1; il limite
  upload 60/min e il body 64 MiB sono verificati con test unitari/ASGI e
  `nginx -t`, non in questo carico;
- metriche: latenze p50/p95/p99 client-side, stato HTTP, CPU/RSS della
  process tree API, righe DB finali, dimensione storage campioni, endpoint
  `/metrics`, avvio API.

## Risultati grezzi (commit `f1da2eb`)

| Fase | Richieste | Durata | Throughput | Errori | p50 | p95 | p99 | Max |
|---|---|---|---|---|---|---|---|---|
| Idle health (10 probe) | 10 | 1,10 s | — | 0 | 6,16 ms | 8,25 ms | 8,25 ms | 8,25 ms |
| Steady (40 rps target) | 320 | 8,019 s | 39,90 rps | 0 (320×201) | 98,26 ms | 148,11 ms | 161,48 ms | 169,35 ms |
| Burst (conc. 40) | 120 | 1,517 s | 79,12 rps | 0 (120×201) | 1031,47 ms | 1463,79 ms | 1473,93 ms | 1488,45 ms |
| Recovery (20 rps target) | 60 | 3,015 s | 19,90 rps | 0 (60×201) | 75,35 ms | 113,28 ms | 116,15 ms | 121,99 ms |

- Idle: CPU 0,0%, RSS 139,30 MB (process tree API).
- Steady: CPU 48,9%, RSS 141,52 MB (+2,22 MB), coda DB nessun errore.
- Avvio API fino a health: 3,945 s.
- Fine prova: `attack_events` 510, `attack_commands` 2510,
  `credential_attempts` 503, `analysis_jobs` 8, `sensor_telemetry` 2,
  `outbox` 0 (outbox Aegis disabilitato in questa prova, non è un test di
  consegna), storage campioni 7.608 byte, RSS API 159,45 MB, CPU API 30,8%,
  `/metrics` 200 (309 righe).
- Sensori: 3 connessioni SSH e 5 HTTP reali; eventi in DB `ssh=3`, `http=6`
  (una connessione HTTP è la probe di readiness del listener); endpoint
  `GET /api/v1/ops/sensors/telemetry` 200 con nodo `bench-node` `online`,
  listener `ssh`/`http` `listening`, sensori non in profilo `disabled`,
  `events_ingested` http 6 / ssh 4, `events_dropped=0`.
- Analisi sequenziali: 4/4 job `completed`, tempo medio 0,131 s (max 0,160 s),
  `analysis_status=complete`, `verdict=no_indicators_in_declared_checks`,
  SHA-256 `bdedcb09521502d831f1a3a2406dbdcaf390b57da76f8d0246e776f71ad972bc`
  corretto su ogni job.
- Upload concorrenti: 4/4 richieste 202, 4/4 job `completed`, 0 errori,
  latenza per job 0,199–0,285 s, tempo totale 0,285 s (media 0,243 s), con
  `FILE_ANALYSIS_MAX_CONCURRENT=2`. Il limite effettivo di 2 thread/analisi,
  incluso il caso timeout, è verificato da `tests/unit/test_analysis_concurrency.py`
  (4 test); il benchmark misura l'esito HTTP reale e non campiona il picco
  di thread attivi.
- Pulizia: `leftovers` vuoto, `own_running` vuoto, `clean=true`;
  `shared_stack` 24 container prima e 24 dopo (`unchanged=true`);
  nessuna risorsa `kraken-bench-*` residua. L'immagine MinIO usata dal probe
  S3 successivo è stata rimossa dopo il probe.

## Run precedente di riferimento (commit `4516fd2`)

| Fase | Richieste | Durata | Throughput | Errori | p50 | p95 | p99 | Max |
|---|---|---|---|---|---|---|---|---|
| Idle health (10 probe) | 10 | 1,09 s | — | 0 | 3,32 ms | 6,57 ms | 6,57 ms | 6,57 ms |
| Steady (40 rps target) | 320 | 8,011 s | 39,95 rps | 0 (320×201) | 87,79 ms | 147,31 ms | 157,89 ms | 164,10 ms |
| Burst (conc. 40) | 120 | 1,741 s | 68,93 rps | 0 | 1121,16 ms | 1667,15 ms | 1685,26 ms | 1685,92 ms |
| Recovery (20 rps target) | 60 | 3,011 s | 19,93 rps | 0 | 50,93 ms | 64,67 ms | 65,61 ms | 69,00 ms |

- Fine prova `4516fd2`: RSS 139,31 MB idle, 141,59 MB steady, 158,84 MB end;
  `analysis_jobs` 4, storage campioni 3.804 byte, `/metrics` 245 righe;
  4/4 analisi complete, tempo medio 0,110 s (max 0,134 s).
- Il run `4516fd2` non aveva la fase di upload concorrenti.

## Lettura dei risultati e limiti

- La latenza ingest include l'hash bcrypt della password catturata (cost 12):
  su una singola CPU, ~25 ms di hash per richiesta spiegano gran parte del
  p50 e limitano il throughput single-process. Con 40 rps il processo API usa
  ~49% di CPU; in burst la coda alza la latenza ma non perde richieste.
- Il benchmark misura un processo uvicorn + runner + Postgres/Redis locale su
  Windows; non misura Docker Desktop, VM, multi-host, carico sostenuto oltre
  10 s, né profili high-interaction/VM (non disponibili).
- I fix `0454115` (parsing multipart dopo auth e rate limit, body limit e
  `proxy_request_buffering off`), `a148853` (executor limitato a
  `FILE_ANALYSIS_MAX_CONCURRENT` e update condizionali contro la race delete),
  `ca1965a` (Redis fail-closed), `00cc4e8` (boundary path locali) e `98d956d`
  (test cleanup/orfani) sono riflessi nel run `f1da2eb`. Il nuovo benchmark
  misura l'upload reale e gli upload concorrenti; non misura in carico il
  limite di 64 MiB, il rate limit 60/min né il timeout con thread ancora
  occupati, coperti dai test unitari/ASGI (`test_upload_limits.py` 11 test,
  `test_analysis_concurrency.py` 4 test, `test_upload_cleanup.py` 5 test,
  `test_analysis_race.py` 1 test).
- Non sono stati misurati: latenza DB pool sotto carico prolungato, crescita
  storage su milioni di righe, retention in parallelo, consegna outbox reale,
  failover, HA, Kubernetes, esaurimento quota/concorrenza oltre T1.
- Decisione capacità: Compose single-node è sufficiente per il tier T1
  definito sopra (steady ≤ 40 eventi/s con 0 errori e p95 < 500 ms sull'host
  di prova, upload concorrenti completati con limite 2). Qualsiasi numero
  superiore o HA richiede nuovo benchmark e infrastruttura dedicata;
  K8s/HA Kraken resta non dimostrato e bloccato da risorse indipendenti.
- Eventuale obiettivo futuro di 5.000 eventi/s per Kraken: non richiesto dal
  piano Kraken, non dichiarato e non misurato. Il numero 5.000 eventi/s
  appartiene al target Aegis (100 host). Se il proprietario vorrà portare
  anche Kraken a quel target, serviranno workload dedicato (protocolli,
  payload, durata), hardware definito, harness e benchmark con evidenza raw,
  documentati separatamente; fino ad allora resta `not proven`.
- Pulizia: container/volume/rete del test rimossi; `cleanup.clean=true`,
  `leftovers` e `own_running` vuoti, `shared_stack` 24→24
  `unchanged=true`. Dal commit `3a42220` `cleanup_evidence` registra
  `added_outside`/`removed_outside` e fallisce solo per risorse proprie
  (`leftovers`, `own_running`); il probe RDP verifica anche
  `images_removed`. Le misure del run `4516fd2` restano storiche; il run
  `f1da2eb` è la misura corrente post-fix.
- Limiti di concorrenza e risorse: upload max 64 MiB
  (`FILE_ANALYSIS_MAX_BYTES`), rate limit upload 60/min per IP client
  (`RATE_LIMIT_DEFAULT`), analisi concorrenti max 2 per processo
  (`FILE_ANALYSIS_MAX_CONCURRENT`, executor bounded oltre al semaforo),
  timeout 30 s, worker batch 20, container API 1 CPU/1 GiB/300 pids. La quota
  storage resta applicata dal ciclo retention orario (non admission control)
  e il limite di concorrenza è per processo, non distribuito. I test mirati
  coprono 64 MiB esatto/oltre limite, 60 richieste + 61ª a 429, input viewer
  non consumato, timeout/errori con rilascio slot e delete admin durante
  analisi; mancano prove di esaurimento oltre T1.
