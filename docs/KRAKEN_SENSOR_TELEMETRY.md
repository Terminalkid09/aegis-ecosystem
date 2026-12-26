# Kraken 5.0 — Telemetria sensori e ingest (K3, parziale)

Documento del perimetro Kraken. Descrive la telemetria per sensore, heartbeat
runner → API, visibilità di errori/drop/latenza di ingest, redazione e
timeline, e ciò che resta aperto. Aggiornamento 2026-12-26 (commit `6e46d49`):
bucket `unknown` telemetria, profilo disabilitato/vuoto visibile, reset gauge
dei sensori rimossi, config desiderata malformata tollerata, redazione
Cookie/URL credenziali/token di sessione, provenienza timeline
osservato/inferito e rimozione NTLM da Telegram/outbox.

## Cosa viene misurato

Modulo `services/kraken/honeypot/telemetry.py`, in-process nel container
honeypot, per ogni sensore (`ssh`, `http`, `ftp`, `telnet`, `smb`, `rdp`) e
bucket chiuso `unknown`:

- `listener_up` e `listener_reason`: il sensore chiama
  `telemetry.listener_started(<name>)` dopo che il bind/ascolto è riuscito;
  il runner (`_supervise_listener`) registra l'eccezione (tipo + messaggio,
  massimo 200 caratteri) se il listener non parte o termina con errore;
- `connections`: connessioni accettate, incrementate dai sensori (HTTP, RDP,
  FTP, Telnet, SSH e SMB raw/impacket; per FTP/SMB anche dai callback in
  thread);
- `events_ingested` / `events_dropped`: esito di ogni POST
  `/api/v1/events/ingest` in `_post_ingest`. Un HTTP non-2xx (incluso 422 su
  payload malformato) o un'eccezione è un drop, con `last_error` uguale a
  `http_<status>` o al nome dell'eccezione;
- `ingest_latency_seconds` (ultima POST) e `max_ingest_latency_seconds`
  (picco): latenza dell'invio dell'evento all'API, non il ritardo end-to-end
  dall'inizio della sessione;
- `last_event_at` (ultima connessione) e `last_ingest_at` (ultimo tentativo di
  ingest).

Un nome sensore sconosciuto viene raggruppato nel bucket `unknown`. Il bucket
è accettato dallo schema telemetria (pattern chiuso
`ssh|http|ftp|telnet|smb|rdp|unknown`), persistito come riga visibile
`disabled` e esportato nella metrica con label chiusa `unknown`, così un
singolo errore di label non fa più rifiutare l'intero snapshot con 422 e non
rende invisibile il drop. `enabled` del profilo accetta solo i sei sensori
reali.

## Heartbeat runner → API

`honeypot/runner.py`:

- ogni servizio del profilo è avviato da `_supervise_listener`, così un
  listener che fallisce non ferma gli altri e il motivo resta visibile;
- `_heartbeat_loop` invia ogni `SENSOR_HEARTBEAT_INTERVAL_S` (default 30) un
  POST a `/api/v1/sensors/telemetry` con `X-Internal-API-Key`, payload
  `{node_id, profile, version, enabled, sensors}`;
- `node_id` viene da `SENSOR_NODE_ID` (default `local`);
- la chiave interna non è mai loggata né inclusa nella risposta;
- `_enrolled_heartbeat` con `SENSOR_NODE_ID`/`SENSOR_KEY` legge la config
  firmata e invia l'heartbeat con `X-Sensor-Key`; una risposta config non
  JSON o con `version` non intera viene scartata con warning sintetico (senza
  chiave) e nessun heartbeat, senza fermare il loop di telemetria;
- un profilo desiderato diverso da quello in esecuzione riporta
  `applied_version=0` (nodo `degraded` lato API) invece di dichiararlo
  applicato; i profili non vengono ricaricati a caldo.

Endpoint interno (`app/api/v1/endpoints/sensors.py`):

- `POST /api/v1/sensors/telemetry`: solo con `X-Internal-API-Key` valida
  (confronto in tempo costante), altrimenti 401. Payload validato con limiti
  (sensori da insieme chiuso incluso `unknown`, contatori e latenze limitati,
  timestamp entro il 2100, `node_id` sicuro). Ogni report sostituisce lo
  snapshot del nodo:
  - i sensori non più presenti in un report non vuoto vengono rimossi e i
    relativi gauge Prometheus vengono azzerati (`listener_up=0`,
    `events_ingested=0`, `events_dropped=0`);
  - un report con `sensors=[]` (profilo disabilitato/vuoto) non fa sparire il
    nodo: vengono mantenute/creati sei righe `disabled` (`not in profile`),
    una per sensore noto, con `reported_at` aggiornato e gauge a listener 0;
  - una riga con `sensor: "unknown"` resta visibile con contatori/errore;
  - aggiorna le metriche Prometheus. Non registra audit (telemetria operativa
    ad alta frequenza, nessun dato sensibile).

## Visibilità in lettura

`GET /api/v1/ops/sensors/telemetry` (permesso `ops:read` → viewer, analyst,
admin; 401 senza autenticazione):

- per ogni nodo: `profile`, `version`, `reported_at`, `age_seconds`,
  `status` (`online` se `age_seconds <= SENSOR_TELEMETRY_STALE_S`, default 90;
  altrimenti `stale`), `enabled`, `sensors`; un nodo con profilo vuoto resta
  presente con `enabled: []` e sei sensori `disabled`;
- per ogni sensore riportato: `status` = `disabled` se la riga non è nel
  profilo (`enabled=false`), altrimenti `listening` se `listener_up` è vero o
  `down`; `reason`, contatori, `last_error`, latenze e timestamp;
- i sensori noti non presenti nello snapshot del nodo sono elencati come
  `disabled` con `reason: "not in profile"`, così un sensore spento non è
  silenzioso;
- nessuna password, comando, contenuto di richiesta, NTLM hash o chiave è
  presente nella telemetria.

Metriche Prometheus (`app/core/metrics.py`, label `sensor` da insieme chiuso
incluso `unknown`):

- `kraken_sensor_listener_up{sensor}`;
- `kraken_sensor_events_ingested{sensor}` e
  `kraken_sensor_events_dropped{sensor}`;
- `kraken_sensor_ingest_latency_seconds{sensor}` (picco riportato);
- `kraken_sensor_last_event_timestamp_seconds{sensor}`;
- `kraken_sensor_telemetry_last_report_timestamp_seconds`.

Persistenza: tabella `sensor_telemetry` (migrazione `0009`, vincolo unico
`(node_id, sensor)`, downgrade reversibile).

## Redazione segreti in comandi, outbox, Telegram e timeline

`app/core/redaction.py` maschera con `***` il valore letterale dei segreti
nei comandi catturati: `Authorization: Bearer|Basic|Token|Digest ...`,
`Cookie`/`Set-Cookie` header (valore tra apici o fino a fine riga),
credenziali userinfo in URL `http(s)://user:pass@host`, `password/passwd/pwd/
secret/token/api_key/access_key/private_key/client_secret/sessionid/session_id/
csrf/csrftoken` con `=` o `:`, `curl/wget/http -u|--user|--http-user user:pass`,
`sshpass -p`, `--password`, `export *PASS*|*TOKEN*|*KEY*|*SECRET*|*CRED*=...`.

- `ingest_sensor_event` redige i comandi prima di salvare `AttackCommand`,
  prima dell'outbox, dell'event bus, di Telegram e del SIEM. La struttura e
  l'ordine dei comandi restano evidenza.
- `ntlm_hash` e `password` non vengono inviati a Telegram né serializzati
  nell'outbox; il DB conserva l'hash password e il materiale NTLM per
  evidenza interna. La timeline espone solo `password_present`,
  `password_hash_present`, `ntlm_hash_present`.
- Limite dichiarato: la redazione è best-effort e lessicale; encoding,
  header non standard o opzioni non riconosciute possono lasciare un segreto.
  Testo limitato a 4096 caratteri, comandi a 512.

## Timeline sessione

`GET /api/v1/events/{session_id}/timeline` (permesso `data:read`, 401 senza
auth, 403 viewer, 404 sessione assente) restituisce:

- `items` ordinati per `sequence`: sessione, poi credenziali, comandi,
  artefatti per timestamp e, a parità, per tipo (credential, command,
  artifact) e id riga; ogni item ha `sequence`, `kind`, `timestamp` e `data`
  (oggetto; la sessione contiene `session_id`, `attacker_ip`, `sensor_type`,
  `context`; credenziali/comandi/artefatti i campi sotto descritti);
- credenziali: solo `password_present`, `password_hash_present`,
  `ntlm_hash_present` (mai hash o plaintext);
- comandi: testo redatto e flag `redacted`. Il flag è `true` solo quando la
  riga legacy non redatta viene mascherata in lettura; i comandi nuovi sono
  già redatti all'ingest e possono avere `redacted=false` pur essendo
  mascherati;
- artefatti: `filename`, `sha256`, `size` (nessun path);
- `provenance`: `source`/`context` (`sensor` o `lab` da `threat_tags`),
  `sensor_type`, `capture_model` che dichiara che il timestamp per azione è
  l'ora di inserimento riga, `redaction`, e gli elenchi espliciti `observed`
  (payload/dati catturati, ordine e timestamp di inserimento Kraken),
  `inferred` (`context` da `threat_tags`, flag `redacted`, timestamp come ora
  di inserimento) e `not_observed` (timestamp per comando lato sensore, ordine
  pacchetti indipendente dall'arrivo, telemetria guest high-interaction);
- `ordering` descrive la chiave di ordinamento;
- replay della stessa `session_id` è idempotente (restituisce lo stesso
  evento, nessun comando/outbox duplicato).

UI: pulsante `Timeline` per sessione in `events.js`; apre un dialog
accessibile (`#timeline-dialog`) che legge la timeline con `apiFetch`
(quindi con token, senza esporre URL API non autenticabili) e mostra
sequenza, tipo, timestamp, dettaglio redatto e provenance. Filtri `smb` e
`rdp` aggiunti al menu sensore in `events.html`. Nessuna modifica UI in
questo passaggio.

## Enrollment runner

Con `SENSOR_NODE_ID` e `SENSOR_KEY` il runner (`honeypot/runner.py`,
`_enrolled_heartbeat`) chiama `GET /api/v1/ops/sensors/{node_id}/config`
con header `X-Sensor-Key`, poi `POST .../heartbeat` con `applied_version` e
`health` (`profile`, `enabled`, stato listener per sensore). Se il profilo
desiderato differisce da quello in esecuzione, riporta `applied_version=0`
(stato `degraded` lato API) invece di dichiarare applicato il nuovo
profilo. Errori HTTP, di rete o config malformata sono loggati senza chiave e
non fermano il loop di telemetria. La chiave non è mai loggata.

Limite: i profili non vengono ricaricati a caldo; una modifica di profilo
richiede il riavvio del runner con il nuovo profilo.

## Test eseguiti

`tests/unit/test_sensor_pipeline_k3.py` (6 test, nuovo il 2026-12-26):

- redazione Cookie header, credenziali in URL, `sessionid`/`csrftoken` in
  query/valori, senza segreti residui;
- ingest DB reale con replay: comandi redatti, password hashata, NTLM solo
  presenza in timeline, nessun segreto in timeline/Telegram/outbox,
  provenienza osservato/inferito/limiti;
- endpoint `/events/ingest`: replay idempotente (201 stesso id, un solo
  comando), input malformati (sensor_type/IP/porta/session_id/comandi) → 422
  senza righe evento;
- `_post_ingest` con HTTP 422 → drop visibile (`http_422`,
  `last_ingest_ok=false`);
- profilo disabilitato/vuoto: nodo `online` con sei sensori `disabled` e
  `reason: not in profile`; bucket `unknown` accettato, visibile con drop e
  `last_error`; rimozione sensore con reset gauge;
- heartbeat enrollment con config non JSON o `version` non intera: nessun
  crash, nessun POST heartbeat, sola GET.

Test K3 esistenti:

`tests/unit/test_sensor_telemetry_k3.py` (9 test): `_post_ingest` 201/500/
eccezione/sensore sconosciuto; transizioni listener; sensori reali HTTP, RDP
(banner), FTP (thread); `_supervise_listener` buono/fallito; endpoint
telemetria 401/422/upsert/rimozione; `GET /ops/sensors/telemetry` 401/viewer,
online/stale, disabled, metriche; migrazione `0009` upgrade/vincolo
unico/downgrade/re-upgrade.

`tests/unit/test_k3_residuals.py` (10 test): redazione forme comuni; ingest
reale DB/timeline; righe legacy; endpoint timeline 401/403/404/200
analista/admin; listener HTTP reale; SSH reale (`asyncssh` server+client);
Telnet reale (socket + `FakeShell`, sandbox disattivata); SMB raw reale
(`_handle_raw`); enrollment runner con client finto (header
`X-Sensor-Key`, mismatch `applied_version=0`, 401 senza POST, nessuna chiamata
senza env); presenza pannello UI telemetria/link timeline.

Evidenza locale 2026-12-26: `pytest tests/unit/test_sensor_pipeline_k3.py
tests/unit/test_k3_residuals.py tests/unit/test_sensor_telemetry_k3.py -q
--no-cov` → 25 passed (insieme a static/file/engines: 64 passed); suite
completa in `ci_check.sh` con `SKIP_PIP_AUDIT=1` → unit 378 passed/2 skipped,
integration 55 passed, secret scan 185 file 0 finding. RDP live non è stato
rieseguito in questo passaggio: l'evidenza RDP live citata sotto resta quella
storica del 2026-12-25, non un nuovo test.

## Limiti e parti K3 non completate

- `ingest_latency_seconds` misura la POST all'API, non il ritardo tra inizio
  sessione e ingest (i sensori inviano l'evento alla chiusura della sessione).
- Il timestamp dei comandi è l'ora di inserimento riga; i sensori non
  inviano ancora un timestamp per singolo comando. La ricostruzione timeline
  è deterministica sui dati fixture ma non pretende di ricostruire l'ordine
  pacchetti lato sensore oltre l'ordine di arrivo.
- High-interaction timeline (VM), guest isolation e runtime K3b restano
  **BLOCKED**: mancano host KVM dedicato con `/dev/kvm`, guest pulita e prove
  negative; il native lab in-process non è una VM isolata e non viene
  presentato come tale.
- RDP end-to-end live: verificato storicamente il 2026-12-25 con
  `scripts/k3_rdp_live_probe.py` (xrdp ricostruito da `rdp/Dockerfile`,
  FreeRDP3 reale, API/DB isolati): eventi auth failed e session success con
  IP/username, nessuna password salvata; esito in
  `CredentialAttempt.success` (`False` per AUTHFAIL, `True` per access
  granted; commit `cc32238`, test `test_rdp_credential_success.py`). Rerun
  audit: 5 eventi in DB/API, `credential_success=true` verificato dal probe,
  `images_removed=true`, `leftovers` vuoto; desktop XFCE non revisionato
  visivamente né isolato su VM. Non è un test di questo passaggio e non
  rende PASS i gate install/join/E2E/VM.
- Browser/UI: smoke Edge/Playwright storico con 10 check verdi; nessuna
  modifica UI in questo passaggio e nessun nuovo test browser; screen reader
  reale non provato.
- I profili non vengono ricaricati a caldo dal runner; serve riavvio.
- Redazione lessicale best-effort: possono sfuggire segreti con encoding o
  opzioni non previste.
