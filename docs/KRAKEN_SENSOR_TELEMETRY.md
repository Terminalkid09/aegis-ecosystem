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

## Residui K3 implementati

### Redazione segreti nei comandi

`app/core/redaction.py` maschera con `***` il valore letterale dei segreti
nei comandi catturati: `Authorization: Bearer|Basic|Token|Digest ...`,
`password/passwd/pwd/secret/token/api_key/access_key/private_key/client_secret`
con `=` o `:` (valore quotato o non quotato), `curl/wget/http -u|--user|--http-user
user:pass`, `sshpass -p`, `--password`, `export *PASS*|*TOKEN*|*KEY*|*SECRET*|*CRED*=...`.

- `ingest_sensor_event` redige i comandi prima di salvare `AttackCommand`,
  prima dell'outbox, dell'event bus, di Telegram e del SIEM. La struttura e
  l'ordine dei comandi restano evidenza.
- Limite dichiarato: la redazione è best-effort e lessicale; encoding o
  opzioni non riconosciute possono lasciare un segreto. Testo limitato a
  4096 caratteri, comandi a 512.

### Timeline sessione

`GET /api/v1/events/{session_id}/timeline` (permesso `data:read`, 401 senza
auth, 403 viewer, 404 sessione assente) restituisce:

- `items` ordinati per `sequence`: sessione, poi credenziali, comandi,
  artefatti per timestamp e, a parità, per tipo (credential, command,
  artifact) e id riga; ogni item ha `sequence`, `kind`, `timestamp` e
  `data` (oggetto; la sessione contiene `session_id`, `attacker_ip`,
  `sensor_type`, `context`; credenziali/comandi/artefatti i campi sotto
  descritti);
- credenziali: solo `password_present`, `password_hash_present`,
  `ntlm_hash_present` (mai hash o plaintext);
- comandi: testo redatto, `redacted` bool (vero anche per righe legacy non
  redatte in DB);
- artefatti: `filename`, `sha256`, `size` (nessun path);
- `provenance`: `source`/`context` (`sensor` o `lab` da `threat_tags`),
  `sensor_type`, `capture_model` che dichiara che il timestamp è l'ora di
  inserimento riga, `redaction`;
- `ordering` descrive la chiave di ordinamento.

UI: pulsante `Timeline` per sessione in `events.js`; apre un dialog
accessibile (`#timeline-dialog`) che legge la timeline con `apiFetch`
(quindi con token, senza esporre URL API non autenticabili) e mostra
sequenza, tipo, timestamp, dettaglio redatto e provenance. Filtri `smb` e
`rdp` aggiunti al menu sensore in `events.html`.

### Enrollment runner

Con `SENSOR_NODE_ID` e `SENSOR_KEY` il runner (`honeypot/runner.py`,
`_enrolled_heartbeat`) chiama `GET /api/v1/ops/sensors/{node_id}/config`
con header `X-Sensor-Key`, poi `POST .../heartbeat` con `applied_version` e
`health` (`profile`, `enabled`, stato listener per sensore). Se il profilo
desiderato differisce da quello in esecuzione, riporta `applied_version=0`
(stato `degraded` lato API) invece di dichiarare applicato il nuovo
profilo. Errori HTTP o di rete sono loggati senza chiave e non fermano il
loop di telemetria. La chiave non è mai loggata.

Limite: i profili non vengono ricaricati a caldo; una modifica di profilo
richede il riavvio del runner con il nuovo profilo.

### Vista UI telemetria

In `operations.html` (scheda sensori) c'è il pannello `Sensor runner
telemetry` (`#sensor-telemetry-body`, `#sensor-telemetry-status`), caricato
da `loadSensorTelemetry()` in `operations.js` tramite
`GET /api/v1/ops/sensors/telemetry`: nodo, profilo, versione, stato, età
report, tabella sensori con listener, motivo/last error, connessioni,
ingestiti, scartati, picco latenza e ultimo evento, più stato di errore con
Retry. La UI non è verificata in browser (Chrome assente).

### Test reali sensori ed enrollment

`tests/unit/test_k3_residuals.py` (10 test):

- redazione: forme segrete comuni mascherate, comandi benigni invariati,
  limiti di lunghezza;
- ingest reale su DB: comandi redatti in tabella, hash password non
  plaintext, timeline ordinata e senza segreti/path;
- redazione righe legacy in timeline;
- endpoint timeline: 401/403/404/200 analista/admin, redazione nel JSON;
- listener HTTP reale su porta effimera: `listener_up` vero;
- SSH reale (`asyncssh` server + client): connessione contata, payload
  ingest con IP, sessione e username;
- Telnet reale (socket + `FakeShell`, sandbox disattivata): login, comando
  `id`, `exit`, payload con comandi;
- SMB raw reale (`_handle_raw` su socket): risposta, connessione e payload
  `SMB negotiation`;
- enrollment runner con client finto: header `X-Sensor-Key`, `applied_version`
  uguale o `0` su mismatch, 401 senza POST, nessuna chiamata senza env;
- presenza pannello UI telemetria e link/filtri timeline.

Comandi: `pytest tests/unit/test_k3_residuals.py -q --no-cov`.

## Limiti e parti K3 non completate

- `ingest_latency_seconds` misura la POST all'API, non il ritardo tra inizio
  sessione e ingest (i sensori inviano l'evento alla chiusura della sessione).
- Il timestamp dei comandi è l'ora di inserimento riga; i sensori non
  inviano ancora un timestamp per singolo comando.
- Timeline high-interaction (VM) e runtime K3b: restano aperti, dipendono da
  host KVM/VM.
- RDP end-to-end live: verificato il 2026-12-25 con
  `scripts/k3_rdp_live_probe.py` (xrdp ricostruito da `rdp/Dockerfile`,
  FreeRDP3 reale, API/DB isolati): eventi auth failed e session success con
  IP/username, nessuna password salvata; l'esito è persistito in
  `CredentialAttempt.success` (`False` per AUTHFAIL, `True` per access
  granted; commit `cc32238`, test `test_rdp_credential_success.py`). Rerun
  audit: 5 eventi in DB/API, `credential_success=true` verificato dal probe,
  `images_removed=true`, `leftovers` vuoto; desktop XFCE non revisionato
  visivamente né isolato su VM.
- Browser/UI: smoke Edge/Playwright con 10 check verdi (inclusi tab da
  tastiera, skip link, Escape/focus, viewer 403); screen reader reale non
  provato.
- I profili non vengono ricaricati a caldo dal runner; serve riavvio.
- Redazione lessicale: possono sfuggire segreti con encoding o opzioni non
  previste.
