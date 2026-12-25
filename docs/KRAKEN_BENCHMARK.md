# Kraken 5.0 — benchmark Kraken-on, workload tier e capacità (K7)

Data prova: 2026-12-25. Commit runtime misurato: `4516fd2` (branch
`feat/kraken`, worktree `../aegis-wt-kraken`). Macchina: Windows 11
(10.0.26300), Python 3.15.2, 16 CPU logiche, 33.811.169.280 byte di RAM,
~410 GB liberi. Ambito: Kraken standalone su host singolo con dipendenze
reali isolate (PostgreSQL 16 e Redis 7 in container dedicati, API uvicorn e
runner sensori reali in processi host). Non è un benchmark Kubernetes/HA.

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
| **T1** | Community / piccolo team, single-node Compose | steady 20–40 eventi/s per 8 s; burst ≥100 richieste con concorrenza 40; recovery 20 eventi/s per 3 s; sensori SSH/HTTP reali; 4 job triage C++ | steady 0 errori e p95 < 500 ms; burst 0 errori e nessuna perdita silenziosa; recovery 0 errori e p95 < 200 ms; sensori in DB/telemetria con drop 0; 4/4 report `complete` | **PASS misurato** su host singolo |
| **T2+** | Oltre T1: carico sostenuto > 40 eventi/s, Compose containerizzato, multi-host, HA/K8s | non definito | richiede benchmark dedicato prima di qualsiasi soglia | **non provato / blocked** |

T1 è una baseline su un host Windows con dipendenze reali; non prova HA,
failover, Kubernetes, VM/high-interaction né altri host. Un carico oltre T1
richiede un nuovo benchmark e una nuova dichiarazione di soglie.

## Soglie dichiarate e risultati T0/T1

| Profilo | Soglia dichiarata | Esito |
|---|---|---|
| Idle | Health p95 < 50 ms, errore 0, RSS API < 300 MB | **Pass** (p95 6,57 ms, CPU 0%, RSS 139,31 MB) |
| Steady community/piccolo team | 20–40 eventi/s per 8 s, errore 0, p95 < 500 ms | **Pass** (39,95 rps, errore 0, p95 147,31 ms) |
| Burst | 100+ richieste con concorrenza 40, errore 0, nessuna perdita silenziosa | **Pass** (120 richieste, 0 errori, latenza elevata attesa) |
| Recovery | Ritorno a 20 eventi/s con errore 0 e p95 < 200 ms | **Pass** (19,93 rps, errore 0, p95 64,67 ms) |
| Sensori reali | SSH e HTTP reali arrivano in DB e telemetria; drop 0 | **Pass** |
| Analisi reale | Upload C++ calcolatrice → worker → report `complete` / `no_indicators_in_declared_checks` / SHA-256 corretto | **Pass** (4/4 job) |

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
- analisi: 4 upload reali di `calculator.cpp` via
  `POST /api/v1/ops/analysis-jobs` con polling fino a completamento;
- metriche: latenze p50/p95/p99 client-side, stato HTTP, CPU/RSS della
  process tree API, righe DB finali, dimensione storage campioni, endpoint
  `/metrics`, avvio API.

## Risultati grezzi (commit `4516fd2`)

| Fase | Richieste | Durata | Throughput | Errori | p50 | p95 | p99 | Max |
|---|---|---|---|---|---|---|---|---|
| Idle health (10 probe) | 10 | 1,09 s | — | 0 | 3,32 ms | 6,57 ms | 6,57 ms | 6,57 ms |
| Steady (40 rps target) | 320 | 8,011 s | 39,95 rps | 0 (320×201) | 87,79 ms | 147,31 ms | 157,89 ms | 164,10 ms |
| Burst (conc. 40) | 120 | 1,741 s | 68,93 rps | 0 | 1121,16 ms | 1667,15 ms | 1685,26 ms | 1685,92 ms |
| Recovery (20 rps target) | 60 | 3,011 s | 19,93 rps | 0 | 50,93 ms | 64,67 ms | 65,61 ms | 69,00 ms |

- Idle: CPU 0,0%, RSS 139,31 MB (process tree API).
- Steady: CPU 42,7%, RSS 141,59 MB (+2,28 MB), coda DB nessun errore.
- Avvio API fino a health: 2,953 s.
- Fine prova: `attack_events` 510, `attack_commands` 2510,
  `credential_attempts` 503, `analysis_jobs` 4, `sensor_telemetry` 2,
  `outbox` 0 (outbox Aegis disabilitato in questa prova, non è un test di
  consegna), storage campioni 3.804 byte, RSS API 158,84 MB, `/metrics` 200
  (245 righe).
- Sensori: 3 connessioni SSH e 5 HTTP reali; eventi in DB `ssh=3`, `http=6`
  (una connessione HTTP è la probe di readiness del listener); endpoint
  `GET /api/v1/ops/sensors/telemetry` 200 con nodo `bench-node` `online`,
  listener `ssh`/`http` `listening`, sensori non in profilo `disabled`,
  `events_dropped=0`.
- Analisi: 4/4 job `completed`, tempo medio 0,110 s (max 0,134 s),
  `analysis_status=complete`, `verdict=no_indicators_in_declared_checks`,
  SHA-256 `bdedcb09521502d831f1a3a2406dbdcaf390b57da76f8d0246e776f71ad972bc`
  corretto su ogni job.

## Lettura dei risultati e limiti

- La latenza ingest include l'hash bcrypt della password catturata (cost 12):
  su una singola CPU, ~25 ms di hash per richiesta spiegano gran parte del
  p50 e limitano il throughput single-process. Con 40 rps il processo API usa
  ~43% di CPU; in burst la coda alza la latenza ma non perde richieste.
- Il benchmark misura un processo uvicorn + runner + Postgres/Redis locale su
  Windows; non misura Docker Desktop, VM, multi-host, carico sostenuto oltre
  10 s, né profili high-interaction/VM (non disponibili).
- Non sono stati misurati: latenza DB pool sotto carico prolungato, crescita
  storage su milioni di righe, retention in parallelo, consegna outbox reale,
  failover, HA, Kubernetes.
- Decisione capacità: Compose single-node è sufficiente per il tier T1
  definito sopra (steady ≤ 40 eventi/s con 0 errori e p95 < 500 ms sull'host
  di prova). Qualsiasi numero superiore o HA richiede nuovo benchmark e
  infrastruttura dedicata; K8s/HA Kraken resta non dimostrato e bloccato da
  risorse indipendenti.
- Eventuale obiettivo futuro di 5.000 eventi/s per Kraken: non richiesto dal
  piano Kraken, non dichiarato e non misurato. Il numero 5.000 eventi/s
  appartiene al target Aegis (100 host). Se il proprietario vorrà portare
  anche Kraken a quel target, serviranno workload dedicato (protocolli,
  payload, durata), hardware definito, harness e benchmark con evidenza raw,
  documentati separatamente; fino ad allora resta `not proven`.
- Pulizia: container/volume/rete del test rimossi; `cleanup.clean=true`,
  `shared_stack.unchanged=true` (20 container condivisi prima e dopo in quel
  run, non toccati). Run successivi hanno registrato variazioni esterne dello
  stack condiviso (26 e 22 container) senza modifiche da parte degli script
  Kraken, che rimuovono solo le proprie risorse etichettate. Dal commit
  `3a42220` `cleanup_evidence` registra `added_outside`/`removed_outside` e
  fallisce solo per risorse proprie (`leftovers`, `own_running`); il probe
  RDP verifica anche `images_removed`. Le misure sopra restano quelle del
  commit `4516fd2` e non sono state rieseguite dopo i fix di cleanup.
- Limiti di concorrenza e risorse: un job di analisi statica è limitato a
  64 MiB (`FILE_ANALYSIS_MAX_BYTES`, ora effettivo via middleware API e proxy
  nginx di sviluppo, commit `7b62874`) e 30 s (`FILE_ANALYSIS_TIMEOUT_S`);
  l'upload admin è rate-limited a 60/min per IP client (`RATE_LIMIT_DEFAULT`)
  e le analisi concorrenti sono limitate a `FILE_ANALYSIS_MAX_CONCURRENT`
  (default 2 per processo, commit `5f1c309`); il worker recupera al massimo 20
  job per ciclo. Il compose limita l'API a 1 CPU/1 GiB/300 pids. Questi limiti
  e i fix `7b62874`/`5f1c309`/`26cf138` non sono stati sottoposti a un nuovo
  benchmark: i numeri T0/T1 restano quelli del commit `4516fd2`, single-host,
  senza prova di esaurimento quota/concorrenza oltre T1, senza HA/K8s e senza
  attribuzione del target Aegis 5.000 eventi/s.
