# Kraken 5.0 — Telemetria sensori e ingest (K3, parziale)

Documento del perimetro Kraken. Descrive la telemetria per sensore, heartbeat
runner → API, visibilità di errori/drop/latenza di ingest, redazione e
timeline, e ciò che resta aperto. Aggiornamento 2026-12-26 (commit `6e46d49`):
bucket `unknown` telemetria, profilo disabilitato/vuoto visibile, reset gauge
dei sensori rimossi, config desiderata malformata tollerata, redazione
Cookie/URL credenziali/token di sessione, provenienza timeline
osservato/inferito e rimozione NTLM da Telegram/outbox. Aggiornamento
2026-12-27 (corsia Deception/Pipeline, branch `feat/kraken-deception`, base
`79ff459`): provenance bounded e redatta in `commands`, inventario protocolli,
stati listener/stop/queue-drop/profili non supportati, test dedicati, prova
Compose disposable, RDP live BLOCKED e outbox live BLOCKED. Nessuna modifica a
UI, schema, migrazioni o contratti cross-service.

## Inventario protocolli, profili e modalità (2026-12-27)

Profili chiusi (`services/kraken/profiles/`): `web-api` (ssh:2222, http:8080),
`office-appliance` (ssh:2222, http:8080, ftp:2121 con pasv 30000-30009,
telnet:2323), `smb-ad` (ssh:2222, http:8080, smb:4445 `engine=impacket`,
rdp:33890). Il runner avvia solo i servizi del profilo; un servizio non
dichiarato è `disabled`/`not in profile`. Per tutti: enrollment opzionale
(`SENSOR_NODE_ID`+`SENSOR_KEY`: `GET /api/v1/ops/sensors/{id}/config` con
`X-Sensor-Key`, `POST .../heartbeat`; profilo desiderato diverso →
`applied_version=0`), heartbeat telemetria ogni `SENSOR_HEARTBEAT_INTERVAL_S`
(default 30, minimo 1) con `X-Internal-API-Key`, un solo task supervisionato
per listener (`_supervise_listener`), `listener_started` solo dopo bind/avvio
riuscito, `listener_stopped` con `reason="stopped"` su stop pulito,
`listener_failed` con tipo+errore (max 200 caratteri) su errore o uscita
inattesa, `port=0` supportato con porta effettiva in `bound_port`. Tutti i
sensori chiudono i client attivi allo stop e sono stati provati in stop e
restart (unit test dedicati); il runner non ricarica i profili a caldo.

- **SSH** (`honeypot/sensors/ssh_sensor.py`, `asyncssh`): profili `web-api`,
  `office-appliance`, `smb-ad`; engine emulato, auth `accept_any=true`
  registrata `auth[simulated]`. `handle_client` registra `response[simulated]`
  banner, `input[observed]` comandi, `output[simulated] executed=false` con
  `FakeShell` oppure `output[broker-sandbox] isolation="broker-container-not-vm"`
  se il broker crea un container sandbox (non VM). Errori/missing:
  `input[missing] connection_closed_by_client`, `client_break`,
  `no_commands_or_auth_observed`; broker exec fallito → `output[missing]
  broker_exec_failed` + fallback simulato dichiarato. Evento inviato a
  `connection_lost`; `session_id` per connessione, peer e `sensor_port` reali;
  stop chiude anche connessioni attive; restart provato. Limiti: output broker
  è container sandbox, non guest VM; nessun timestamp per singolo comando.
- **HTTP** (`http_sensor.py`, asyncio): profili `web-api`,
  `office-appliance`, `smb-ad`; risposte statiche simulate (`response[simulated]
  executed=false`), nessuna esecuzione/proxy. Registra `context[observed]`,
  request line/header catturati/body sample redatti come `input[observed]`;
  timeout/chiusura/reset senza richiesta → `input[missing]` con
  `request_timeout`, `connection_closed_without_request` o
  `connection_reset` e risposta HTTP 400 simulata; stop chiude i client attivi;
  restart provato. Limiti: parsing richiesta best-effort; timeout di lettura
  default 5 s; nessuna sessione applicativa reale.
- **FTP** (`ftp_sensor.py`, `pyftpdlib`): profilo `office-appliance`, engine
  decoy reale su filesystem decoy (`mode="emulated-service"`, engine
  `pyftpdlib`). `pre_process_command`/`respond` registrano comandi come
  `input[observed]` (PASS mascherato `PASS ***`), risposte come
  `response[decoy-engine]`; `auth[simulated]`; upload `STOR` come
  `artifact[observed]` con size/SHA-256; download `RETR` come
  `output[decoy-engine]`. Evento costruito a `on_disconnect`; nessun comando
  → `input[missing] no_ftp_commands_observed`. Coda ingest interna capacity
  1000; drop prima dell'ingest (`queue_full`, `event_loop_unavailable`,
  `event_loop_closed`) visibili in telemetria. Stop `close_all` + join thread,
  restart provato. Limiti: credenziali accettate sempre, filesystem decoy non
  VM.
- **Telnet** (`telnet_sensor.py`, asyncio): profilo `office-appliance`;
  banner/login simulati, `auth[simulated] accept_any=true`, shell
  `FakeShell` (`output[simulated]`) o broker (`output[broker-sandbox]`);
  password non inclusa in `commands` (solo campo ingest, poi hash). Missing:
  `{stage}_timeout`/`{stage}_connection_closed`, `login_username_eof`,
  `login_password_eof`, `no_commands_observed`; broker fallito →
  `output[missing] broker_exec_failed` + `response[simulated]`;
  `login_timeout` default 8 s; stop chiude client attivi; restart provato.
- **SMB raw** (`smb_sensor.py`, motore `raw`): usato quando il profilo/
  settings seleziona `raw` (default settings `impacket`; `smb-ad` usa
  `impacket`). Negotiate SMB2 simulato (`response[simulated]`), parsing
  NTLM type-3 con challenge per connessione: input `ntlm_type3=true/false` e
  `auth[observed] method="ntlmv2" ntlm_material=true`; `ntlm_hash` resta solo
  nel campo ingest (non in `commands`). Missing: `smb_negotiate_timeout`,
  `smb_negotiate_connection_closed`, `smb_negotiate_eof`,
  `smb_session_setup_timeout`, `smb_session_setup_connection_closed`,
  `smb_session_setup_eof`; `mode="emulated-raw-negotiation"`; stop chiude
  client e socket, restart provato. Limiti: nessuna condivisione/file
  interattiva in raw.
- **SMB impacket** (`smb_sensor.py`, motore `impacket`): profilo `smb-ad`;
  server SMB2 decoy con share e callback auth in thread; coda ingest 1000 con
  stessi drop visibili; `context engine="impacket"`, input `SMB2
  authentication`, `auth[observed] ntlmv2`; errori avvio `impacket_unavailable`
  (libreria assente, nessun fallback silenzioso a raw) o
  `impacket_engine: ...` → `listener_failed`, thread fermato con timeout 3 s.
  Stop/restart verificati con fake engine e failure mode; `impacket` non è
  installato nel venv locale, quindi il test reale `test_smb_engine.py` è
  SKIPPED su questa macchina.
- **RDP banner** (`rdp_sensor.py`, asyncio): profilo `smb-ad`; solo banner
  X.224, `mode="emulated-banner"`, `banner_only=true auth_relay=false`.
  Connection Request valida → `response[simulated]` con Connection Confirm;
  richiesta invalida → `response[missing] invalid_x224_request_not_confirmed`;
  timeout/chiusura/reset senza dati → `input[missing]` (`request_timeout`,
  `connection_closed_without_request`, `connection_reset`) +
  `response[missing] no_x224_request_no_banner_sent`; nessun banner inventato.
  `read_timeout` 5 s, `hold_time` 0.2 s; stop chiude client, restart provato.
  Limiti: non è un server RDP completo, nessuna autenticazione/relay.
- **RDP xrdp shipper** (`rdp/log_shipper.py`, container `rdp/`): servizio
  xrdp reale in container con XFCE, `mode="real-xrdp-container"`,
  `interaction="container-service"`, `high_interaction="false"`,
  `vm_isolation="false"`; tail incrementale di auth/xrdp/sesman, dedupe
  bounded, POST ingest con 3 tentativi. Eventi TCP connection hanno
  `commands=[]` (non sono comandi post-auth); auth/session hanno
  `context[observed]` + `event[observed] <legacy>` +
  `missing[evidence] per_command_timestamp`; record senza IP sorgente
  attribuibile vengono saltati con avviso stderr (nessun IP inventato);
  password mai inviate. Stop su SIGTERM/SIGINT. Test unit 12 pass; live
  end-to-end RDP **BLOCKED** in questo passaggio (vedi §Evidenza e handoff).
- **High-interaction / VM**: `vm_preflight` dichiara `available=false`,
  `runtime_implemented=false`, profili `not available` su questo host; non
  esistono guest/KVM disposable. I sensori SSH/Telnet/SMB/FTP e il container
  xrdp restano emulati o container-service e non vanno presentati come VM
  high-interaction; nessun claim di contenimento production senza test
  negativo su guest isolato.

## Provenienza in `commands` (schema congelato)

Per non cambiare lo schema `SensorEventIn`, la provenance usa il campo
`commands` già esistente: ogni riga inizia con un tag chiuso tra
`context[observed]`, `input[observed]`, `input[missing]`,
`response[simulated]`, `response[decoy-engine]`, `response[missing]`,
`output[simulated]`, `output[broker-sandbox]`, `output[decoy-engine]`,
`output[missing]`, `auth[simulated]`, `auth[observed]`, `artifact[observed]`,
`event[observed]`, `missing[evidence]`. `honeypot/evidence.py` applica
`redact_command` a ogni valore, limita ogni riga a 512 caratteri e la lista a
200 righe (incluso `context[observed]`), aggiungendo
`missing[evidence] reason="command_list_limit"` se tronca. `context[observed]`
contiene protocollo, profilo, modalità/interazione, peer, `sensor_port`,
`session_id` e `captured_at`; `mode` distingue `emulated`,
`emulated-service`, `emulated-raw-negotiation`, `emulated-banner`,
`real-xrdp-container`; `interaction` distingue `emulated` da
`container-service`; `output[broker-sandbox]` dichiara
`isolation="broker-container-not-vm"`. Le righe di risposta simulata hanno
`executed=false` quando nessun comando è stato eseguito.

Esempio reale (prova Compose disposable del 2026-12-27, credenziali oscurate
nell'artefatto; l'ingest salva solo hash/flag e non espone password in
timeline/outbox/Telegram):

```json
{
  "sensor_type": "ftp",
  "attacker_ip": "172.19.0.4",
  "attacker_port": 40142,
  "sensor_port": 2121,
  "session_id": "95127949-8e59-4204-863d-a9ef461ec8ed",
  "username": "alice",
  "password": "***",
  "commands": [
    "context[observed] protocol=\"ftp\" profile=\"office-appliance\" mode=\"emulated-service\" interaction=\"emulated\" peer=\"172.19.0.4:40142\" sensor_port=2121 session_id=\"95127949-8e59-4204-863d-a9ef461ec8ed\" captured_at=\"2026-12-27T11:28:05+00:00\" engine=\"pyftpdlib\"",
    "input[observed] protocol=\"ftp\" command=\"USER alice\"",
    "input[observed] protocol=\"ftp\" command=\"PASS ***\"",
    "auth[simulated] method=\"ftp\" username=\"alice\" result=\"accepted\" accept_any=true",
    "input[observed] protocol=\"ftp\" command=\"STOR upload.txt\"",
    "artifact[observed] protocol=\"ftp\" direction=\"upload\" filename=\"upload.txt\" size=14 sha256=\"9336bfa21a14640f0aba0adbf8ba82bc086630351f89b5c9edf6d80e68e35381\" text=\"STOR upload.txt (14 bytes, sha256=9336bfa21a14640f0aba0adbf8ba82bc086630351f89b5c9edf6d80e68e35381)\""
  ]
}
```

Esempio di connessione HTTP senza richiesta (non viene inventato un input):

```json
{"sensor_type":"http","attacker_ip":"172.19.0.4","attacker_port":59632,"sensor_port":8080,"session_id":"132b1649-a18d-4c8c-8984-e2f153fa8c20","commands":["context[observed] protocol=\"http\" profile=\"office-appliance\" mode=\"emulated\" interaction=\"emulated\" peer=\"172.19.0.4:59632\" sensor_port=8080 session_id=\"132b1649-a18d-4c8c-8984-e2f153fa8c20\" captured_at=\"2026-12-27T11:28:05+00:00\"","input[missing] reason=\"connection_closed_without_request\" protocol=\"http\"","response[simulated] protocol=\"http\" status=400 bytes=146 server=\"Apache/2.4.57 (Ubuntu)\" executed=false"]}
```

Handoff API/UI (nessuna modifica UI in questa corsia):
`GET /api/v1/events/{session_id}/timeline` continua a restituire `items`
ordinati (sessione, credenziali, comandi, artefatti) con i comandi redatti e
`provenance.observed/inferred/not_observed`. La UI può riconoscere il tag con
`^(?P<tag>[a-z]+)\[(?P<kind>observed|simulated|decoy-engine|broker-sandbox|missing)\]\s*(?P<rest>.*)$`
per mostrare badge distinti (input osservato, risposta simulata/output decoy,
evidenza mancante) e non confondere un timeout con attività; non deve
inferire esecuzione da `response[simulated]`/`output[simulated]`. Il timestamp
resta quello di inserimento evento/riga (i sensori non inviano timestamp per
singolo comando; lo shipper RDP lo dichiara esplicitamente).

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
  `http_<status>` o al nome dell'eccezione; alla fine di una sessione
  `last_error` torna `null` dopo un ingest riuscito; i drop prima dell'ingest
  (`telemetry.record_drop` per coda FTP/SMB piena, event loop non disponibile
  o chiuso: `queue_full`, `event_loop_unavailable`, `event_loop_closed`)
  incrementano `events_dropped`, impostano `last_ingest_ok=false` e
  `last_error`, ma non aggiornano `last_ingest_at` (il payload non ha mai
  raggiunto l'API);
- `listener_stopped` / `listener_failed`: uno stop pulito imposta
  `listener_up=false` e `listener_reason="stopped"`; un errore di bind/start o
  un'uscita inattesa imposta `listener_reason` con tipo e messaggio (max 200
  caratteri) o `impacket_unavailable`/`impacket_engine: ...`; un listener
  fermo non viene mai mostrato online solo perché il processo runner esiste;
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
  - un sensore `enabled` ma assente da un report non vuoto viene creato/
    mantenuto `down`, con `enabled=true`, `listener_up=false`,
    `reason="enabled in profile but not reported by runner"` e contatori
    azzerati (non viene declassato a `not in profile`);
  - un sensore riportato ma non `enabled` è forzato `listener_up=false`,
    `status=disabled`, `reason="not in profile"` se mancante;
  - un report con `sensors=[]` (profilo disabilitato/vuoto) non fa sparire il
    nodo: vengono mantenute/creati sei righe `disabled` (`not in profile`),
    una per sensore noto, con `reported_at` aggiornato, contatori/attività
    azzerati e gauge a listener 0; se un nome è ancora in `enabled` senza
    report resta `down` con il motivo `enabled in profile...`;
  - i sensori non più presenti (inclusi bucket `unknown` o righe rimosse)
    vengono eliminati e i relativi gauge Prometheus vengono azzerati
    (`listener_up=0`, `events_ingested=0`, `events_dropped=0`);
  - una riga con `sensor: "unknown"` resta visibile con contatori/errore;
    un profilo non supportato viene riportato dal runner (best-effort, prima
    di `SystemExit(2)`) come `profile=<nome>`, `enabled=[]`,
    `sensor="unknown"` con `listener_reason="unsupported profile: ..."`,
    mentre i sei sensori noti restano `disabled`/`not in profile`;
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
  `down`; `reason`, contatori, `last_error`, latenze e timestamp. Un nodo
  `online` con tutti i listener `down` o `disabled` è visibile come tale: la
  presenza del processo runner non implica un listener attivo;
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

## Test eseguiti (storico 2026-12-26)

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

## Evidenza 2026-12-27 (corsia Deception/Pipeline)

Ambiente: Windows 11, Git Bash, `.venv315/Scripts/python.exe` (Python
3.15.2), Docker Desktop Linux 29.5.3, worktree `.tmp/kraken-deception-wt`
branch `feat/kraken-deception` da base `79ff459`; stack live
`http://127.0.0.1:13000/` e stack condivisi non modificati. Artefatti grezzi in
`docs/benchmarks/5.0/kraken-deception-2026-12-27/`.

| Comando (in `services/kraken` del worktree) | Exit | Esito |
|---|---|---|
| `python -m pytest tests/unit/test_deception_evidence.py tests/unit/test_rdp_log_shipper.py tests/unit/test_sensor_telemetry_k3.py tests/unit/test_k3_residuals.py tests/unit/test_sensor_pipeline_k3.py tests/unit/test_ftp_sensor.py tests/unit/test_http_sensor.py tests/unit/test_smb_rdp_sensors.py tests/unit/test_smb_engine.py tests/unit/test_runner_health.py tests/unit/test_profiles_and_scenarios.py tests/unit/test_rdp_credential_success.py tests/unit/test_source_ip_linux.py tests/unit/test_outbox.py tests/unit/test_aegis_ingest.py tests/unit/test_vm_preflight_k3b.py tests/unit/test_shell.py tests/unit/test_kraken_security_hardening.py tests/unit/test_security.py tests/unit/test_schemas.py tests/unit/test_compose_exposure.py tests/unit/test_lab_wave7.py tests/unit/test_plugin_security.py tests/unit/test_rbac.py -q --no-cov` | 0 | 211 passed, 2 skipped in 48,25 s; skip: `test_smb_engine.py` (`impacket` non installato) e `test_source_ip_linux.py` (Linux-only). `test_deception_evidence.py` 20 nuovi test: redaction/bounds/profilo, HTTP timeout+mancante, SSH simulated/broker/stop+restart, Telnet idle+attivo, FTP comandi/risposte/artefatti/coda/stop, SMB raw timeout/NTLM/stop, SMB impacket missing engine/start failure/fake auth+coda+stop, RDP banner valido/invalido/idle/stop, stop+restart con client idle per HTTP/Telnet/RDP/SMB raw/FTP, timeline DB con provenance senza segreti, profilo non supportato via API telemetria; artefatto `targeted-unit.txt` |
| `python -m pytest tests/integration -q --no-cov` | 0 | 55 passed in 16,96 s; artefatto `integration.txt` |
| `python -m pytest tests/unit/test_outbox.py tests/unit/test_aegis_ingest.py tests/unit/test_sensor_pipeline_k3.py tests/unit/test_vm_preflight_k3b.py -q --no-cov` | 0 | 24 passed in 3,42 s (outbox/ingest unit, nessun DB condiviso); artefatto `outbox-k3-preflight.txt` |
| `python .tmp/kraken-deception-probe/run_compose_probe.py` (dalla radice progetto; driver temporaneo non versionato) | 0 | Compose disposable su rete `internal: true`, nessuna porta pubblicata, volume e progetto con token casuale e collision check; 4 listener `office-appliance` up; client reale HTTP/FTP/Telnet/SSH nella rete isolata; 5 eventi ingest con provenance, `input[missing]` HTTP idle, `artifact[observed]` FTP, `output[simulated]` SSH, `auth[simulated]` Telnet; nessun segreto nei `commands`; artefatto eventi sanitizzato (`password`/`ntlm_hash` oscurati); profilo `no-such-profile` exit 2 e telemetria `unknown` con `unsupported profile: ...`; bind su `203.0.113.254` exit 124 con quattro listener `down` e `OSError` in telemetria/log; cleanup `leftovers` vuoti, `temp_dir_removed=true`, `clean=true`; artefatti `compose-probe.json`, `compose-probe-run.txt`, `compose-events.jsonl` |
| `python scripts/k3_rdp_live_probe.py` | 1 | **BLOCKED** prima di creare risorse: `RuntimeError: local image not available: ubuntu:24.04`. Inventario: target `aegis-kraken-rdp:local` presente; `ubuntu:24.04` assente; nessun `xfreerdp`/`xfreerdp3`; `mstsc.exe` host è GUI interattiva non isolata/disposable; WSL Ubuntu Running non è VM disposable; `test_rdp_log_shipper.py` 12 pass e test RDP banner passano a livello protocollo. Handoff script fuori perimetro: `services/kraken/scripts/k3_rdp_live_probe.py` righe 287/325/329/335 confrontano `commands` con la vecchia riga singola, incompatibile con la provenance multi-riga; righe 165/214 pubblicano porte loopback. Dettagli e output grezzo in `rdp-live-blocked.txt` |
| `gh run list --branch feat/kraken --limit 8 --json ...` e `gh run view 52086106412 --json jobs ...` | 0 | CI corrente sulla base `79ff459`: Endpoint Packaging `52086106284` success; Aegis CI/CD Pipeline `52086106412` failure. Step falliti fuori ownership, workflow non modificati: Kraken Build & Test / Dependency audit (Pillow 13.0.0), Supply Chain (audit + SBOM) / Trivy HIGH/CRITICAL, Lint & Analyze / Audit Frontend runtime dependencies. Il branch `feat/kraken-deception` non era ancora su origin al momento della verifica |
| `python -m ruff check honeypot app/api/v1/endpoints/sensors.py tests/unit/test_deception_evidence.py ...`; `python -m compileall -q app honeypot rdp`; `python scripts/secret_scan.py`; `git diff --check` | 0 | Ruff pulito sui file modificati, compileall ok, secret scan 0 finding, nessun whitespace error; output nel report finale e artefatti di questo passaggio |

Outbox Kraken→Aegis live: **BLOCKED** per questo passaggio — nessuno stack
suite isolato disponibile; gli stack attivi sono condivisi/live e non vanno
toccati; nessun DB condiviso, nessun nuovo comando Aegis, nessun cambio
contrattuale. I test unit `test_outbox.py` (9) e `test_aegis_ingest.py` (3) e
`test_sensor_pipeline_k3.py` (6) verificano serializzazione senza segreti,
retry/outbox e ingest; l'interoperabilità live con Brain resta handoff da
eseguire su stack suite disposable dedicato.

## Limiti e parti K3 non completate

- `ingest_latency_seconds` misura la POST all'API, non il ritardo tra inizio
  sessione e ingest (i sensori inviano l'evento alla chiusura della sessione).
- Il timestamp dei comandi è l'ora di inserimento riga; i sensori non
  inviano ancora un timestamp per singolo comando. Lo shipper RDP dichiara
  `missing[evidence] reason="per_command_timestamp"`. La ricostruzione
  timeline è deterministica sui dati fixture ma non pretende di ricostruire
  l'ordine pacchetti lato sensore oltre l'ordine di arrivo.
- High-interaction timeline (VM), guest isolation e runtime K3b restano
  **BLOCKED**: mancano host KVM dedicato con `/dev/kvm`, guest pulita e prove
  negative; il native lab in-process non è una VM isolata e non viene
  presentato come tale. I profili SSH/Telnet/SMB/FTP sono emulati o
  `output[broker-sandbox]` (container, non VM); il container xrdp dichiara
  `high_interaction="false"` e `vm_isolation="false"`.
- RDP end-to-end live: **BLOCKED** il 2026-12-27 per assenza di client
  isolato disposable (inventario e comando in `rdp-live-blocked.txt`).
  Restano validi solo come evidenza storica 2026-12-25 (non rieseguita) i
  risultati con xrdp + FreeRDP3 in API/DB (`credential_success` persistito,
  commit `cc32238`); desktop XFCE non revisionato visivamente né isolato su
  VM. Il probe fuori perimetro va aggiornato per la provenance multi-riga e
  per un client disposable; nessun claim live nuovo.
- Outbox Kraken→Aegis live **BLOCKED** (suite isolata assente); i test unit
  passano ma non provano interoperabilità Brain/secret rotation/outage reali.
- SMB `impacket` non è installato nel venv locale: l'engine reale non è
  stato eseguito qui (test skippato); copertura con fake engine e failure
  mode espliciti. Il profilo `smb-ad` quindi resta non provato end-to-end su
  questa macchina.
- La prova Compose disposable usa un mock API HTTP, non l'API Kraken reale:
  prova isolamento/failure mode/provenance dei listener, non persistenza DB,
  migrazioni o endpoint telemetria (coperti dai test unit/API).
- Browser/UI: smoke Edge/Playwright storico con 10 check verdi; nessuna
  modifica UI in questo passaggio e nessun nuovo test browser; screen reader
  reale non provato.
- I profili non vengono ricaricati a caldo dal runner; serve riavvio.
- Redazione lessicale best-effort: possono sfuggire segreti con encoding o
  opzioni non previste.
