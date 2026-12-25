# Kraken 5.0 — Telemetria sensori e ingest (K3, parziale)

Documento del perimetro Kraken. Descrive la parte K3 implementata il
2026-12-25 (telemetria per sensore, heartbeat runner → API, visibilità di
errori/drop/latenza di ingest) e ciò che resta aperto.

## Cosa viene misurato

Modulo `services/kraken/honeypot/telemetry.py`, in-process nel container
honeypot, per ogni sensore (`ssh`, `http`, `ftp`, `telnet`, `smb`, `rdp`):

- `listener_up` e `listener_reason`: il sensore chiama
  `telemetry.listener_started(<name>)` dopo che il bind/ascolto è riuscito;
  il runner (`_supervise_listener`) registra l'eccezione (tipo + messaggio,
  massimo 200 caratteri) se il listener non parte o termina con errore;
- `connections`: connessioni accettate, incrementate dai sensori (HTTP, RDP,
  FTP, Telnet, SSH e SMB raw/impacket; per FTP/SMB anche dai callback in
  thread);
- `events_ingested` / `events_dropped`: esito di ogni POST
  `/api/v1/events/ingest` in `_post_ingest`. Un HTTP non-2xx o un'eccezione è
  un drop, con `last_error` uguale a `http_<status>` o al nome dell'eccezione;
- `ingest_latency_seconds` (ultima POST) e `max_ingest_latency_seconds`
  (picco): latenza dell'invio dell'evento all'API, non il ritardo end-to-end
  dall'inizio della sessione;
- `last_event_at` (ultima connessione) e `last_ingest_at` (ultimo tentativo di
  ingest).

Un nome sensore sconosciuto viene raggruppato in `unknown`.

## Heartbeat runner → API

`honeypot/runner.py`:

- ogni servizio del profilo è avviato da `_supervise_listener`, così un
  listener che fallisce non ferma gli altri e il motivo resta visibile;
- `_heartbeat_loop` invia ogni `SENSOR_HEARTBEAT_INTERVAL_S` (default 30) un
  POST a `/api/v1/sensors/telemetry` con `X-Internal-API-Key`, payload
  `{node_id, profile, version, enabled, sensors}`;
- `node_id` viene da `SENSOR_NODE_ID` (default `local`);
- la chiave interna non è mai loggata né inclusa nella risposta.

Endpoint interno (`app/api/v1/endpoints/sensors.py`):

- `POST /api/v1/sensors/telemetry`: solo con `X-Internal-API-Key` valida
  (confronto in tempo costante), altrimenti 401. Payload validato con limiti
  (sensori da insieme chiuso, contatori e latenze limitati, timestamp entro il
  2100, `node_id` sicuro). Ogni report sostituisce lo snapshot del nodo:
  i sensori non più presenti vengono rimossi. Aggiorna le metriche Prometheus.
  Non registra audit (telemetria operativa ad alta frequenza, nessun dato
  sensibile).

## Visibilità in lettura

`GET /api/v1/ops/sensors/telemetry` (permesso `ops:read` → viewer, analyst,
admin; 401 senza autenticazione):

- per ogni nodo: `profile`, `version`, `reported_at`, `age_seconds`,
  `status` (`online` se `age_seconds <= SENSOR_TELEMETRY_STALE_S`, default 90;
  altrimenti `stale`), `enabled`, `sensors`;
- per ogni sensore riportato: `status` (`listening` o `down`), `reason`,
  contatori, `last_error`, latenze e timestamp;
- i sensori noti non presenti nello snapshot del nodo sono elencati come
  `disabled` con `reason: "not in profile"`, così un sensore spento non è
  silenzioso;
- nessuna password, comando, contenuto di richiesta o chiave è presente nella
  telemetria.

Metriche Prometheus (`app/core/metrics.py`, label `sensor` da insieme chiuso):

- `kraken_sensor_listener_up{sensor}`;
- `kraken_sensor_events_ingested{sensor}` e
  `kraken_sensor_events_dropped{sensor}`;
- `kraken_sensor_ingest_latency_seconds{sensor}` (picco riportato);
- `kraken_sensor_last_event_timestamp_seconds{sensor}`;
- `kraken_sensor_telemetry_last_report_timestamp_seconds`.

Persistenza: tabella `sensor_telemetry` (migrazione `0009`, vincolo unico
`(node_id, sensor)`, downgrade reversibile).

## Test eseguiti

`tests/unit/test_sensor_telemetry_k3.py` (9 test):

- `_post_ingest` con client finto: 201 → ingested, 500 → dropped
  (`http_500`), eccezione → dropped (`RuntimeError`), sensore sconosciuto;
- transizioni listener up/down + motivo, contatori connessioni;
- sensori reali su socket locali: HTTP (`200`, payload con peer/sessione),
  RDP (banner X.224), FTP (conteggio connessione dal thread pyftpdlib);
- `_supervise_listener` con listener buono e listener che fallisce;
- endpoint interno: 401 senza chiave/chiave errata, 422 su payload non validi
  (sensore, lunghezza, negativo, `node_id`), upsert e rimozione sensore;
- `GET /ops/sensors/telemetry`: 401 senza auth, 200 viewer, stato
  `online`/`stale`, sensore `disabled`, metriche aggiornate;
- migrazione `0009` upgrade → vincolo unico → downgrade → re-upgrade su SQLite
  temporaneo.

Suite completa dopo K3: `pytest tests/unit -q --no-cov` → 226 passed,
2 skipped; `pytest tests/integration -q --no-cov` → 55 passed.

## Limiti e parti K3 non completate

- `ingest_latency_seconds` misura la POST all'API, non il ritardo tra inizio
  sessione e ingest (i sensori inviano l'evento alla chiusura della sessione).
- SSH, Telnet e SMB non hanno un test K3 dedicato sul conteggio telemetria;
  i test esistenti dei sensori restano la copertura per il loro protocollo.
- Il runner non usa ancora l'enrollment con `sensor_key`/`sensor_node`
  esistente (`/ops/sensors`); `SENSOR_NODE_ID` è solo un'etichetta. Un
  sensore revocato non viene bloccato a livello di heartbeat.
- RDP end-to-end live con client e target isolato: non eseguito (ambiente
  senza client/target dedicato).
- Timeline high-interaction ordinata (peer/session identity, comandi/output
  con timestamp, artefatti, redazione segreti) e distinzione esplicita tra
  profili simulati e high-interaction: non implementate/verificate in K3;
  restano aperte, con K3b per il runtime VM e l'isolamento.
- Nessun test browser/UI per la nuova vista (Chrome non presente
  nell'ambiente); nessuna voce di menu dedicata aggiunta.
- PostgreSQL/Redis reali non provati (test su SQLite temporaneo e Redis finto).
