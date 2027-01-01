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

**Aggiornamento 2026-12-30 (branch `5.0/par-kraken-deception`):** backend e
UI native Lab rimossi (K4b fuori GA; `/lab/*` → 404, storico `/ops/lab-runs`
read-only); RDP live container **PASS** (exit 0, client reale `xfreerdp3`,
cleanup pulito); broker sandbox tmpfs `/tmp` e `/home/sandbox` corretti e
catturabili con prova disposable (exit 0); preflight `/dev/kvm` corretto per
accesso reale; **runtime Deception high-interaction VM implementato**
(QEMU/KVM disposable, opt-in) con prova live WSL/KVM **27/27 PASS**; profilo
Analysis `dynamic_analysis` resta esplicitamente **BLOCKED/non implementato**.
Dettagli in `docs/KRAKEN_VM_RUNTIME.md` e nella sezione 2026-12-30 in coda.

**Aggiornamento 2027-01-01 (hardening sensori e credenziali):** HTTP escaping
Host e lettura richiesta bounded con deadline totale; cattura credenziali dai
form di login (`/login`, `/wp-login.php`, `/owa/auth.owa`,
`/RDWeb/Pages/en-US/login.aspx` con campi `DomainUserName`/`UserPass`),
dall'header `Authorization: Basic` e dai corpi JSON di login (`username`/
`password` e alias, percorsi `*/login`/`*/signin`); riepilogo credenziali
`GET /api/v1/events/credentials/summary` ed export sessione redatto
`GET /api/v1/export/sessions/{session_id}` (audit `export.session`); FTP
upload confinato alla root con quota file/root; limiti di sessione per
comando/tempo/riga su telnet e SSH; SMTP separa il budget comandi dai dati
(600 righe, 32 KiB) e rifiuta righe oltre `MAX_LINE` con 500; redazione quote
non terminate, campi `UserPass`/`pass` e valori JSON; recupero VM (match esatto
QMP) e ispezione sandbox hardeniti. Dettagli e test mirati nel blocco
2027-01-01 di `docs/PLAN_5.0/STATUS.md`.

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
  Stop/restart verificati con fake engine e failure mode; su Windows il test
  reale `test_smb_engine.py` è SKIPPED se `impacket` non è nel venv locale;
  il 2026-12-30 è stato eseguito in WSL Linux con `impacket==0.13.1` (insieme
  a `test_source_ip_linux.py`): **2 passed, exit 0**.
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
  end-to-end RDP **PASS il 2026-12-30** (rerun exit 0: 5 righe evento,
  login reale con `xfreerdp3`, nessuna password esposta, cleanup pulito; vedi
  sezione 2026-12-30 in coda).
- **High-interaction / VM**: il runtime Deception high-interaction è
  implementato dal 2026-12-30 (`app/services/deception_vm.py`, API
  `/ops/deception/vm`, provisioning guidato) ed è opt-in su host Linux/KVM con
  permessi `/dev/kvm`; prova live WSL/KVM 27/27 PASS. I sensori
  SSH/Telnet/SMB/FTP e il container xrdp restano emulati o container-service
  (non VM) e non vanno presentati come VM high-interaction. Il profilo
  Analysis `dynamic_analysis` e la sua timeline restano non implementati/
  BLOCKED; il runtime Deception non li sblocca. Vedi
  `docs/KRAKEN_VM_RUNTIME.md` per policy, limiti e matrice prove.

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
{"sensor_type":"http","attacker_ip":"172.19.0.4","attacker_port":59632,"sensor_port":8080,"session_id":"132b1649-a18d-4c8c-8984-e2f153fa8c20","commands":["context[observed] protocol=\"http\" profile=\"office-appliance\" mode=\"emulated\" interaction=\"emulated\" peer=\"172.19.0.4:59632\" sensor_port=8080 session_id=\"132b1649-a18d-4c8c-8984-e2f153fa8c20\" captured_at=\"2026-12-27T11:28:05+00:00\"","input[missing] reason=\"connection_closed_without_request\" protocol=\"http\"","response[simulated] protocol=\"http\" status=400 bytes=146 server=\"Apache/2.4.52 (Ubuntu)\" executed=false"]}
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
credenziali userinfo in URL `http(s)://user:pass@host`,
`password/passwd/pwd/userpass/pass/passcode/passphrase/secret/token/api_key/
access_key/private_key/client_secret/sessionid/session_id/csrf/csrftoken` con
`=` o `:`, chiavi JSON quotate (`"password": "..."`, `"UserPass": "..."`)
con valore anche tra apici, `curl/wget/http -u|--user|--http-user user:pass`,
`sshpass -p`, `--password`, `export *PASS*|*TOKEN*|*KEY*|*SECRET*|*CRED*=...`,
variabili uppercase `*PASS*|*PASSWORD*|*PASSWD*|*TOKEN*|*SECRET*|*API*KEY*|*ACCESS*KEY*|*PRIVATE*KEY*|*CREDENTIAL*=<valore>` anche senza `export`, `mysql|mysqldump|mysqladmin|mysqlsh ... -p<valore>`, `redis-cli -a|--pass <valore>`, `Bearer <token>`. Le sequenze di controllo ANSI (colori/cursore) vengono rimosse prima del matching, così `pass<esc>[0mword=` non spezza la parola chiave; `CONSOLE_REDACTION_NOTE` lo dichiara.

- `ingest_sensor_event` redige i comandi prima di salvare `AttackCommand`,
  prima dell'outbox, dell'event bus, di Telegram e del SIEM. La struttura e
  l'ordine dei comandi restano evidenza.
- `ntlm_hash` e `password` non vengono inviati a Telegram né serializzati
  nell'outbox; il DB conserva l'hash password e il materiale NTLM per
  evidenza interna. La timeline espone solo `password_present`,
  `password_hash_present`, `ntlm_hash_present`.
- Limite dichiarato: la redazione è best-effort e lessicale; encoding,
  header non standard o opzioni non riconosciute possono lasciare un segreto.
  Testo limitato a 4096 caratteri, comandi a 512. Il socket proxy accetta
  script exec fino a 4096 caratteri per il wrapper `timeout` del broker (era
  512), mantenendo la forma fissa `["sh", "-c", script]`.

## Timeline sessione

`GET /api/v1/events/{session_id}/timeline` (permesso `data:read`, 401 senza
auth, 403 viewer, 404 sessione assente) restituisce:

- `items` ordinati per `sequence`: sessione, poi credenziali, comandi,
  artefatti per timestamp e, a parità, per tipo (credential, command,
  artifact) e id riga; ogni item ha `sequence`, `kind`, `timestamp` e `data`
  (oggetto; la sessione contiene `session_id`, `attacker_ip`, `sensor_type`,
  `context`; credenziali/comandi/artefatti i campi sotto descritti);
- credenziali: `username`, `success` (decoy accettato, non compromissione
  reale), `password_present`, `password_hash_present`, `ntlm_hash_present`
  (mai hash o plaintext);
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
  pacchetti indipendente dall'arrivo, telemetria guest high-interaction fusa
  negli item di sessione; la correlazione candidata è in `vm_telemetry`);
- `vm_telemetry`: correlazione additiva con la VM high-interaction attiva,
  calcolata da `deception_vm.correlate_session_with_vm(started_at, ended_at,
  sensor_type, sensor_port)`. Stati: `candidate` (overlap finestra sessione/VM
  e `sensor_port` uguale a `guest_port`/`forwards[].guest_port` →
  `correlated=true`, `confidence="candidate"`, `match_basis` con
  `time_window_overlap` e `guest_port_match`, serial tail bounded redatto
  allegato); `time_window_only`; `not_correlated`; `unavailable` (VM non
  attiva/assente, finestra non valida, oppure errore runtime con fallback
  onesto). Solo in `candidate` il serial viene allegato. `provenance`
  distingue observed/inferred/not_observed; `vm` è una sintesi pubblica senza
  path host (`base_image` escluso). Non prova l'identità dell'attaccante:
  console one-way e nessun guest agent. Un errore del runtime VM non rompe la
  timeline;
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
- High-interaction timeline (VM): il runtime Deception high-interaction è
  implementato e provato dal vivo (WSL Ubuntu/KVM root, Debian cloud image,
  27/27 PASS): la telemetria del runtime è serial console one-way + stato QMP,
  senza guest agent/canale di comando; la timeline comandi/azioni dentro una
  guest decoy richiede strumentazione dell'immagine/seed dell'operatore e non
  è ancora un flusso ingest completo come i sensori emulati. Escape/stress
  hypervisor e benchmark restano da fare. Il profilo Analysis
  `dynamic_analysis` resta **BLOCKED/non implementato**. I profili
  SSH/Telnet/SMB/FTP sono emulati o `output[broker-sandbox]` (container, non
  VM); il container xrdp dichiara `high_interaction="false"` e
  `vm_isolation="false"`.
- RDP end-to-end live: **PASS il 2026-12-30** con rerun del probe in container
  disposable (exit 0, 5 righe evento, `real_login_proven=true`, cleanup
  pulito); il desktop XFCE non è stato revisionato visivamente né è una VM.
  Resta valida come storia il primo passaggio 2026-12-25/26; nessun claim di
  VM high-interaction RDP: per RDP dentro VM serve guest Windows/RDP con
  licenza/media operatore.
- Outbox Kraken→Aegis live **BLOCKED** (suite isolata assente); i test unit
  passano ma non provano interoperabilità Brain/secret rotation/outage reali.
- SMB `impacket`: su Windows il test reale è skippato se `impacket` non è
  nel venv locale; il 2026-12-30 `test_smb_engine.py` e
  `test_source_ip_linux.py` sono stati eseguiti in WSL Linux con
  `impacket==0.13.1` → **2 passed, exit 0**. Resta un test unitario con
  engine reale, non una prova end-to-end con client SMB esterno.
- La prova Compose disposable usa un mock API HTTP, non l'API Kraken reale:
  prova isolamento/failure mode/provenance dei listener, non persistenza DB,
  migrazioni o endpoint telemetria (coperti dai test unit/API).
- Browser/UI: smoke Edge/Playwright storico con 10 check verdi; nessuna
  modifica UI in questo passaggio e nessun nuovo test browser; screen reader
  reale non provato.
- I profili non vengono ricaricati a caldo dal runner; serve riavvio.
- Redazione lessicale best-effort: possono sfuggire segreti con encoding o
  opzioni non previste.

## Evidenza 2026-12-29 (base `7383012`, corsia Deception/Pipeline)

Ambiente: Windows 11, Git Bash, `.venv315/Scripts/python.exe` (Python
3.15.2), Docker Desktop Linux 29.10.2; worktree
`aegis-wt-kraken-deception`, branch `5.0/par-kraken-deception`; stack live e
condivisi non modificati. Nessun traffico offensivo o verso Internet.

### K3 — stato sensori onesto

- `GET /api/v1/ops/sensors/telemetry` declassa i sensori abilitati di un nodo
  `stale` a `status=stale`, conserva il raw `listener_up` ed espone
  `node_status`; il reason mancante diventa `telemetry stale`. I sensori
  assenti dal profilo restano `disabled` espliciti; nessun fallback silenzioso
  per profili non disponibili. RDP banner resta `mode="emulated-banner"`; il
  container xrdp dichiara `vm_isolation=false` (container, non VM).
- Nuovo test `tests/unit/test_sensor_telemetry_visibility.py` (1): un nodo
  stale con listener `up` non viene mostrato come `listening`; un nodo fresco
  resta `online`.
- `tests/unit/test_sensor_telemetry_visibility.py`,
  `test_sensor_pipeline_k3.py`, `test_deception_evidence.py`,
  `test_rdp_credential_success.py`, `test_rdp_log_shipper.py`,
  `test_compose_exposure.py`, `test_vm_preflight_k3b.py`,
  `test_health_broker.py`, `test_socket_proxy.py` → **90 passed**, exit 0;
  `pytest tests/integration/test_health.py` → 4 passed (AUD-29-01);
  `ruff check app tests` → All checks passed, exit 0.
- RDP live end-to-end: **BLOCKED** in questa sessione (nessun client RDP
  disposable/FreeRDP verificato); resta solo l'evidenza storica 2026-12-25
  (non rieseguita) e la copertura unit/protocollo. Nessun nuovo claim live.
  KVM/VM e guest isolation: **BLOCKED** (nessun host KVM disposable).

### AUD-29-02/15 — isolamento rete e socket proxy (stack disposable)

Progetto disposable `aegis-par-kraken-deception`, tag propri
`aegis-par-kraken-deception-{socket-proxy,rdp,sensors}:local`; risorse
rimosse a fine prova (nessun container/rete/immagine residuo).

- Compose: `python scripts/check_compose_limits.py` → PASS, exit 0;
  `python scripts/check_compose_overlays.py` → 6 combinazioni OK, exit 0;
  `docker compose config` root (con overlay honeypot) mostra
  `kraken_docker_proxy`/`kraken_honeypot` `internal: true`, sensori e RDP
  senza `ports` e solo su `kraken_honeypot`, proxy unico servizio con
  `/var/run/docker.sock`; standalone mostra `kraken_honeypot` e
  `kraken_docker_proxy` `internal: true`, `kraken_sensors` senza porte.
- `docker inspect` su rete disposable: `kraken_honeypot` `Internal=true`;
  container sensori su `kraken_honeypot` con `Gateway=""`, porta
  `8000/tcp: null` (solo interna), nessuna default route in
  `/proc/net/route`; container RDP con `Gateway=""`, porta `3389/tcp: null`,
  nessuna default route.
- RDP: `cap_drop=ALL`, `cap_add` solo
  `CHOWN,DAC_OVERRIDE,FOWNER,KILL,SETGID,SETUID`; nel container `sudo` e
  `netcat` assenti. Proxy: `uid=65534(nobody)`, rootfs read-only verificato
  (`touch /app/x` → Read-only file system), `cap_drop=ALL`.
- Proxy live: probe HTTP diretto 10/10 (ping/version/managed list 200,
  create valido raggiunge il daemon con 404 immagine mancante, immagini 403,
  inspect non gestito 403, create privilegiato 403, delete non gestito 403,
  exec start non emesso 403, networks 403); probe `docker-py` 7.1.0 dentro la
  rete proxy: ping/managed list ok, `exec_run` exit 0 con output
  `proxy-exec-ok`, `images` negato 403, payload create accettato dalla policy
  (daemon 404 immagine mancante, pull negato 403); exec inspect consentito
  solo per ID emessi dal proxy.
- Lab cyber-range K4b: proposta Opzione 1 in `docs/KRAKEN_LAB.md`;
  l'operatore non ha approvato riduzione/rimozione (decisione pendente,
  nessuna modifica di scope).

## Aggiornamento 2026-12-30 (base `ad423b2`, branch `5.0/par-kraken-deception`)

Ambiente: Windows 11, Git Bash, Python 3.15.2; WSL Ubuntu per KVM/Linux-only;
Docker Desktop; solo risorse disposable con progetto/tag
`aegis-par-kraken-deception`; stack live/condivisi non toccati.

### Chiusure e stato

1. **Lab ritirato**: backend native Lab e UI rimossi (decisione applicata:
   Lab non è un terzo prodotto, K4b fuori GA). `/api/v1/lab/*` → 404;
   storico `/ops/lab-runs` read-only + write admin legacy; pulizia UI in
   `dashboard.html`, `operations.html`, `activation.js`, `analysis.js`,
   `operations.js`; rimosso `static/js/lab.js`; test
   `test_ui_k5.py::test_retired_lab_ui_is_cleaned_up`.
2. **RDP live container PASS**: `python scripts/k3_rdp_live_probe.py` →
   **exit 0** (2026-12-30, log locale non versionato). Risorse disposable
   (`kraken-rdpit-951c85fc-*`), API reale + Postgres + Redis + container xrdp
   + client `xfreerdp3` in container Ubuntu disposable. Client container
   `exit=0`; xrdp/sesman: `created session (access granted): username
   administrator`, `Session started successfully`; 5 righe evento lette via
   API, `attacker_ips=["::ffff:172.19.0.6"]`,
   `usernames=["administrator"]`, `password_values_in_stored_rows=false`,
   `real_login_proven=true`; shared stack 20 container prima/dopo invariato;
   cleanup `clean=true`, `images_removed=true`, nessun container/volume/rete
   residuo. Limiti: desktop XFCE non revisionato visivamente; è container
   xrdp, **non VM high-interaction** (`vm_isolation=false`).
3. **Broker sandbox tmpfs risolto e provato**: `/home/sandbox` tmpfs con uid
   1000 mode 0700, `/tmp` mode 1777; `broker_disposable_proof.py` →
   **exit 0** su progetto/tag propri, sandbox `network=none` read-only,
   estrazione artefatti `/tmp/probe.txt` e `/home/sandbox/note.txt` con
   SHA-256, symlink `/tmp/link -> /etc/passwd` saltato, sandbox rimossa,
   cleanup `clean=true` (nessuna immagine/container/volume/rete residua).
   La vecchia limitazione di cattura del tmpfs broker è chiusa; il limite
   "container non VM" resta valido.
4. **Preflight KVM reale e runtime VM Deception**: check `/dev/kvm` corretto
   per accesso reale; in WSL `/dev/kvm` è accessibile solo via `wsl -u root`
   (utente normale non nel gruppo `kvm`). Runtime
   `app/services/deception_vm.py` + API `/ops/deception/vm` + provisioning
   `scripts/provision_deception_vm.py` implementati e provati dal vivo: VM
   Debian 12 genericcloud qcow2 reale su QEMU/KVM, **27/27 check PASS,
   exit 0** (SSH loopback, egress host/LAN/Internet/DNS bloccato, no share
   host, conflitto 409, reset pulito, stop/cleanup, TTL 10 s, base hash
   invariato). Dettagli in `docs/KRAKEN_VM_RUNTIME.md`. Limiti: Analysis
   `dynamic_analysis` resta **BLOCKED/non implementato**; escape/stress
   hypervisor, benchmark overhead e immagine RDP/Windows non fatti.
5. **K3 test Linux-only**: in WSL con venv dedicato (`--noconftest`)
   `test_source_ip_linux.py` + `test_smb_engine.py` (`impacket==0.13.1`) →
   **2 passed, exit 0**. Su Windows restano skippati se `impacket` assente.

### Evidenza test 2026-12-30

- Suite mirata Windows: `test_deception_vm.py`,
  `test_vm_preflight_k3b.py`, `test_analysis_engines.py`, `test_rbac.py`,
  `test_ui_k5.py`, `test_broker_capture.py`, `test_socket_proxy.py`,
  `test_docker_manager.py` → **196 passed, exit 0**; suite mirata estesa
  (aggiunti compose exposure, activation honesty, health broker, security,
  K3 residual/telemetry/pipeline/deception evidence/rdp log shipper) →
  **294 passed, exit 0** in 41,27 s; `ruff check app tests` e script
  modificati puliti exit 0; `check_compose_limits.py` e
  `check_compose_overlays.py` (6 configurazioni) PASS exit 0.
- Prova live VM Deception WSL/KVM: **27/27 PASS, exit 0**; log locale non
  versionato; directory temporanee e processi QEMU rimossi a fine prova.
- Prova RDP live e broker disposable: entrambe **exit 0** con cleanup
  completo; nessun file `.tmp` versionato.
- Outbox Kraken→Aegis live: resta **BLOCKED** (suite isolata assente);
  invariati i test unit e l'handoff. K4b fuori GA, non sviluppato.

## Aggiornamento 2026-12-31 — dati operatore (dettaglio redatto, context, telemetria VM)

Branch `5.0/par-kraken-deception`; nessun push/merge/tag; stack condiviso
`aegis-w3`/`aegis-gate` invariato 20/20.

### Backend

- `GET /api/v1/ops/deception/vm/telemetry?max_bytes=2048` (`data:read`):
  read-only, 401 senza auth, 403 viewer; `max_bytes` 1..8192 (fuori range 422).
  Restituisce stato VM, serial tail bounded redatto (`redact_console`), flag
  `redacted` e nota di redazione, provenance
  (`observed`/`inferred`/`not_observed`), `correlation.with_attack_sessions:
  false`; nessun path/attachment della VM. Con VM assente: `active=false` e
  motivo onesto, nessuna console inventata.
- `DeceptionVmManager.serial()` redige il tail bounded (vale anche per
  `/vm/{id}/serial` admin) e mantiene il troncamento a `max_bytes`.
- Dettaglio evento `GET /api/v1/events/{id}` e lista: `malware_samples` solo
  metadati (`id`, `filename`, `sha256`, `size`, `timestamp`) senza `path`;
  credenziali con soli flag `password_present`/`ntlm_hash_present`; comandi
  legacy redatti; campo calcolato `context` (`lab` se
  `threat_tags == 'lab'`, altrimenti `sensor`). Filtro lista
  `context=sensor|lab` additivo (422 per altri valori).
- `redact_console` maschera i segreti letterali per riga, preserva i newline,
  limita a 8192 caratteri e non taglia a 4096 per riga; l'output guest non è
  fidato.

### UI standalone Kraken

- Events: dialog `Details` (dettaglio redatto, credenziali solo presenza,
  comandi redatti, artefatti senza path, context), filtro `Context`, badge di
  provenienza in timeline/dettaglio (`observed`, `simulated`,
  `decoy-engine`, `broker-sandbox`, `missing`) con nota esplicita che
  `simulated`/output generato non è esecuzione; nessuna inferenza di
  esecuzione.
- Dashboard: pannello `High-interaction VM Telemetry` con stato onesto, serial
  redatto in `<pre>` escaped, correlation e provenance; il viewer vede
  l'avviso che serve il ruolo analyst (`data:read`).

### Frontend Aegis (`Kraken.tsx`)

- Sensore derivato da `extra.kraken.sensor || protocol` (fallback
  `process_name` solo ultima risorsa) per grafico, tabella e azioni recenti.
- Badge context `SENSOR`/`LAB`/`UNKNOWN` da `extra.kraken.context` con legenda
  esplicita; il dettaglio dell'evento selezionato mostra `Sensor` e `Context`.

### Evidenza 2026-12-31

- pytest mirato (7 file: `test_operator_data_k5.py`, `test_deception_vm.py`,
  `integration/test_events.py`, `test_k3_actions_camouflage.py`,
  `test_k3_residuals.py`, `test_pagination.py`, `test_schemas.py`) →
  **81 passed, exit 0**; `test_operator_data_k5.py` da solo 7 passed;
  `test_ui_k5.py` 14 passed exit 0; `ruff check` sui file modificati
  `All checks passed!` exit 0; `node --check` JS/CJS OK.
- Smoke browser reale standalone (`python scripts/k5_browser_smoke.py` su
  Docker disposable + Edge/Playwright) → **exit 0, 14/14 check**, 0 errori
  console/pagina, cleanup `clean=true`, stack condiviso 20→20; raw
  `docs/benchmarks/5.0/raw/kraken-ui-operator-2026-12-31.json`, screenshot
  `docs/benchmarks/5.0/raw/ui-2026-12-31-operator/*.png` osservati
  (`dashboard_vm_telemetry.png`, `events_detail.png`, `timeline.png`).
- Frontend Aegis: `node scripts/kraken-attacker-view-e2e.cjs` su Vite isolato
  5200 + API mock → **exit 0, 20/20 check**; `npm run lint` exit 0 (0 errori,
  6 warning preesistenti), `npm run build` (`tsc -b && vite build`) exit 0;
  raw `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2026-12-31.json`,
  screenshot `docs/benchmarks/5.0/raw/ui-2026-12-31/frontend_kraken_attacker_view.png`
  osservato.

### Limiti

- Nello smoke la VM high-interaction non è disponibile sull'host: il pannello
  è verificato nello stato `unavailable` onesto; il ramo attivo con serial
  redatto è coperto da test unitari con manager monkeypatchato, non da una VM
  viva in questo passaggio.
- La redazione console è best-effort sui formati letterali noti; output
  kernel/userland non fidato può usare formati non riconosciuti.
- Correlazione console↔sessioni `attack_events` non collegata
  (`with_attack_sessions=false`), nessun guest agent.
- E2E Aegis con API mock, non contro stack reale né con SSO; nessuno screen
  reader reale; niente malware reale; `dynamic_analysis` resta non
  implementato e bloccato.
- Kraken non è GA-ready: gate aperti invariati in
  `docs/KRAKEN_GA_REVIEW_PACK.md`.

## Aggiornamento 2027-01-01 — correlazione VM candidata, redazione ANSI, timeout sandbox

Branch `5.0/par-kraken-deception`; nessun push/merge/tag; stack condiviso
`aegis-w3`/`aegis-gate` invariato 20/20. Commit di codice della sessione:
`9f966ae` (backend), `a09bcf6` (UI standalone), `3e4e78c` (frontend Aegis),
`e7cff42` (probe isolamento sandbox); questo aggiornamento docs/raw è un commit
successivo.

### Backend

- **Correlazione sessione↔VM candidata**: `GET /api/v1/events/{session_id}/timeline`
  aggiunge `vm_telemetry` senza cambiare `items`, ordinamento o replay. La
  correlazione usa solo overlap della finestra sessione/VM e
  `sensor_port` uguale a `guest_port` o a un `forwards[].guest_port` della VM
  attiva; `correlated=true` solo in stato `candidate`, con
  `confidence="candidate"` e `match_basis=["time_window_overlap",
  "guest_port_match"]`. In `candidate` allega il serial tail bounded già
  redatto; in `time_window_only` e `not_correlated` non allega il serial.
  `vm` è filtrato con `_public_vm_summary` (nessun `base_image` né path host);
  `provenance.observed` distingue VM attiva da
  `"high-interaction VM runtime availability reported by get_telemetry (no active VM)"`.
  La VM high-interaction non è un canale di identità: nessun guest agent,
  console one-way, stessa sessione attaccante non dimostrata. Un errore del
  runtime VM viene catturato e la timeline risponde con `vm_telemetry`
  `unavailable` (la timeline della sessione resta disponibile).
- **Redazione ampliata**: `app/core/redaction.py` rimuove le sequenze ANSI
  prima del matching e maschera anche variabili uppercase `*PASS*`/
  `*PASSWORD*`/`*TOKEN*`/`*SECRET*`/`*API*KEY*`/`*ACCESS*KEY*`/
  `*PRIVATE*KEY*`/`*CREDENTIAL*=<valore>` senza `export`, `mysql* -p<valore>`,
  `redis-cli -a|--pass <valore>` e `Bearer <token>`; `CONSOLE_REDACTION_NOTE`
  dichiara lo strip ANSI. Resta redazione lessicale best-effort.
- **Hardening esecuzione sandbox**: `broker/main.py` limita l'exec a
  `SANDBOX_EXEC_TIMEOUT_S` (default 10, clamp 1..60) con wrapper
  `timeout N sh -c <comando quotato>`; il risultato espone `output` (max
  1 MiB), `exit_code`, `timed_out` (`exit_code == 124`) e `timeout_s`.
  `socket_proxy/server.py` accetta script exec fino a 4096 caratteri (era
  512) per il wrapper quotato, mantenendo la forma fissa
  `["sh", "-c", script]` e il divieto di `User`/`WorkingDir` personalizzati.
- **QEMU**: aggiunto `-no-user-config` alla policy di lancio per non caricare
  file di configurazione utente dell'host; gli altri flag di sicurezza
  (`-nodefaults`, `-sandbox on,obsolete=deny,spawn=deny`, `restrict=on`,
  hostfwd solo loopback) restano invariati.

### UI standalone Kraken

- `events.js`: blocco `High-interaction VM correlation` nella timeline
  (`#timeline-vm-telemetry`) con stato, nota, `match_basis`, confidence,
  forward loopback→guest, serial redatto escaped o motivo di mancato
  allegato, provenance observed/inferred/not-observed. Per `candidate`
  mostra la nota esplicita "Candidate link only: shared time window and
  guest-port match"; per VM assente mostra `UNAVAILABLE` e
  `Serial excerpt not attached`. Nessun path host nel blocco.
- UI/frontend Aegis: `Kraken.tsx` dichiara che timeline sessione unificate e
  correlazione seriale VM candidata restano nella console Kraken, non nel
  frontend.

### Evidenza 2027-01-01

- **Probe WSL/KVM reale** (`scripts/kvm_vm_disposable_probe.py` su WSL
  Ubuntu, QEMU 8.2.2, base locale Ubuntu 24.04 `/root/vm/ubuntu-clean.qcow2`,
  SHA256 `14e3df1bf0f968b9f504de8a9baa993db31af828654d512a10d4bdbe5be459e8`):
  **exit 0, 9/9 check**. Verifica flag QEMU live incluso `-no-user-config`,
  `public_instance` senza path host, serial letto dal ring buffer QMP,
  correlazione `candidate` con `guest_port=3389` e serial allegato, porta
  errata → `time_window_only` con serial non allegato, sessione fuori
  finestra → `not_correlated`, redazione ANSI/segreti, stop pulito e cleanup
  (0 processi QEMU `kraken-vm-`, 0 workdir, SHA base invariato). Raw
  `docs/benchmarks/5.0/raw/kraken-kvm-vm-probe-2027-01-01.json`.
- **Isolamento sandbox Docker disposable** (`scripts/test_sandbox_isolation.py
  --image kraken-sandbox-isolation:k5-20270101 --json-out ...`): **exit 0,
  7/7 check** — build immagine, mount sample read-only, utente `sandbox`,
  rootfs read-only, `network=none` blocca egress, `timeout 1 sleep 5` exit 124
  in 1.91 s nell'immagine, kill switch; stack condiviso 20→20 invariato,
  immagine test rimossa. Raw
  `docs/benchmarks/5.0/raw/kraken-sandbox-isolation-docker-2027-01-01.json`.
- **Smoke browser reale standalone** (`scripts/k5_browser_smoke.py` su Docker
  disposable + Edge/Playwright): **exit 0, 15/15 check**, 0 errori
  console/pagina, cleanup `clean=true`, stack 20→20; raw
  `docs/benchmarks/5.0/raw/kraken-k5-browser-smoke-2027-01-01.json`. Il check
  `events_timeline` verifica il blocco VM nello stato onesto `UNAVAILABLE`
  (nota nessuna VM attiva, serial non allegato, nessun path host);
  `events_timeline_vm_candidate_render` verifica il ramo `candidate` con
  payload malevolo: escaping HTML, nessun path host, serial redatto,
  provenance. Screenshot `raw/ui-2027-01-01/timeline.png` e
  `timeline_vm.png` osservati: mostrano la timeline con blocco
  `High-interaction VM correlation UNAVAILABLE`.
- **Frontend Aegis** (`frontend/scripts/kraken-attacker-view-e2e.cjs` su Vite
  5200 isolato + API mock, `E2E_ART_DIR`/`E2E_OUT_JSON` verso `2027-01-01`):
  **exit 0, 21/21 check** (aggiunto `kraken_ui_handoff_note`), 0 errori
  console/pagina; `npm run lint` exit 0 (0 errori, 6 warning preesistenti),
  `npm run build` (`tsc -b && vite build`) exit 0; raw
  `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2027-01-01.json`,
  screenshot `raw/ui-2027-01-01/frontend_kraken_attacker_view.png` osservato.
- **Test**: pytest mirato 5 file (`test_operator_data_k5.py`,
  `test_broker_capture.py`, `test_ui_k5.py`, `test_deception_vm.py`,
  `test_socket_proxy.py`) **186 passed, exit 0**; `ruff check` su tutti i
  Python modificati/aggiunti `All checks passed!`, exit 0; `node --check`
  JS/CJS exit 0. Raw/screenshot verificati: 0 occorrenze della password decoy.

### Limiti

- Il probe WSL usa una base Ubuntu locale (`ubuntu-clean.qcow2`) e stub per
  `app.core.config`/`psutil` (WSL non ha le dipendenze Python dell'app): prova
  il modulo reale `deception_vm.py` con QEMU/KVM vivo, non l'endpoint HTTP né
  la timeline completa (coperti da test unit con mock). L'immagine Debian
  desktop ufficiale del repo non è stata ricostruita in questa sessione.
- Il test isolamento sandbox prova l'immagine Docker e la policy shell
  (utente non-root, rootfs read-only, egress bloccato, timeout, kill), non
  l'integrazione live broker+proxy né l'isolamento hypervisor; escape/CVE,
  fuzzing e stress restano aperti.
- Nello smoke la VM high-interaction non è disponibile sull'host: il blocco
  timeline è verificato nello stato `unavailable` reale; il ramo `candidate`
  è verificato dal probe WSL (modulo reale), dai test unit e dal rendering
  browser con payload iniettato, non da una VM viva nella console.
- La correlazione è solo candidata (finestra temporale + porta guest), non
  prova l'identità dell'attaccante né azioni/keystroke nel guest; nessun
  guest agent. Redazione best-effort; nessuno screen reader reale, nessun
  malware reale; `dynamic_analysis` resta non implementato/bloccato.
- Kraken non è GA-ready: gate aperti invariati in `docs/KRAKEN_GA_REVIEW_PACK.md`.
## Aggiornamento 2027-01-01 — audit fix, credenziali HTTP Basic/JSON, riepilogo credenziali, export sessione

- **Audit fix**: `redaction.py` maschera `UserPass`/`pass`/`passcode`/`passphrase` e chiavi JSON quotate; `HTTPSensor._parse_request` separa header/body anche con LF; `deception_vm` verifica il path QMP gestito risolvendo path assoluti/relativi; FTP quota copre modalità `x` e `writelines`.
- **Credenziali HTTP**: `HTTPSensor` legge `Authorization: Basic` (base64 valido, limiti 2048 char/1024 byte, split al primo `:`, troncamento username 128/password 256) su qualsiasi metodo/path e corpi JSON su percorsi di login noti o `*/login`/`*/signin` (`application/json` o `+json`), con i campi username/password esistenti. La password resta solo hash lato ingest; header, body e comandi sono redatti nell'evidenza.
- **`GET /api/v1/events/credentials/summary`** (`data:read`): filtri `sensor_type`, `username`, `limit` 1..50; restituisce totali, `unique_usernames`, `accepted_decoy_attempts`, `password_present_attempts`, `ntlm_hash_present_attempts`, `by_sensor` (max 100), `top_usernames` (max `limit`), `recent` (max `limit`), `filters`, `limits`, `semantics`. Mai password/hash/NTLM. `success`/`accepted_decoy` indica accettazione decoy, non account reale.
- **`GET /api/v1/export/sessions/{session_id}`** (`events:export`, rate limit 30/min): JSON scaricabile `kraken_session_<id>.json` con `export_version`, `generated_at`, `session_id`, `summary`, `secrets_policy`, `credentials` (username/esito/presence), `timeline` redatta (stessa di `/events/{id}/timeline`, inclusi `vm_telemetry`); 404 sessione assente; scrive audit `export.session` (`target_type=attack_event`, `format=json`, conteggi).
- **Test**: `test_http_sensor.py` (Basic, JSON, bare-LF), `test_deception_evidence.py` (integrazione Basic/JSON/RDWeb), `test_sensor_pipeline_k3.py` (redazione JSON/UserPass), `test_operator_data_k5.py` (summary ed export con audit e 403 viewer); suite mirata 20 file **360 passed**, ruff pulito. Verifiche solo unitarie/API test client: nessun Docker/QEMU/stack reale in questa sessione; UI non osservata; servizio live non provato.

## Aggiornamento 2027-01-01 — estate casuale persistente, credenziali esca randomiche, operator view

- **Estate per istanza**: `honeypot/estate.py` genera con CSPRNG (seed OS; `KRAKEN_ESTATE_SEED` solo per test/lab) organizzazione, dominio, FQDN e hostname dei nove servizi, rete privata/CIDR/gateway/DNS/IP, profilo OS, banner e dati di HTTP/FTP/SMB/SMTP/MySQL/Redis/SSH/Telnet, filesystem/shell, hardware VM (SMBIOS/ACPI/CPU/disco/MAC/display) e credenziali esca interne (utente/password desktop, `redis.requirepass`/`masterauth`). `KRAKEN_ESTATE_PATH` può cambiare il file; il default è `DATA_DIR/estate/deception_estate.json`, scritto in modo atomico con permessi `0600` su POSIX. Lo stesso estate è riletto dall'API e dai sensori.
- **Sync sensori**: `honeypot/runner.py` chiama `identity.sync_from_api()` prima dei listener; l'API espone `GET /api/v1/ops/deception/estate` solo con `X-Internal-API-Key` e restituisce l'estate diretto (senza loggare il body). Un errore di sync è fail-closed (`SystemExit(3)`); `KRAKEN_ESTATE_LOCAL_ONLY=1` disabilita il sync per test e script standalone. In test/unit il file estate è creato in `DATA_DIR` temporaneo e `conftest.py` imposta `KRAKEN_ESTATE_LOCAL_ONLY=1`.
- **Servizi e VM**: HTTP, FTP, SMTP, MySQL, Redis, SSH, Telnet, SMB e shell usano banner/valori dell'estate; i profili `smb-ad`/`enterprise-decoy` usano `share_name`/`server_name: auto`. `deception_hardware.py`, `deception_vm.py`, `build_deception_desktop_image.py`, `provision_deception_vm.py` e i probe K3 leggono hardware/rete/credenziali dall'estate; immagine desktop e seed ISO sono legate a `estate_id` (rebuild dichiarato, password mai stampata).
- **Nessun segreto esca in vista operatore/export/log**: `GET /api/v1/ops/deception/operator-view` (`ops:read`) espone solo sommario estate, host, preview sensori e check onesti; esclude `vm.password`, `redis.requirepass`, `redis.masterauth` e non restituisce campi credenziale. I check riportano `estate_single_source`, `legacy_defaults_removed`, `operator_redaction`, `randomized_decoy_credentials`, `estate_persistence` e `fingerprint_parity` (quest'ultimo sempre `partial`). Gli endpoint operatore/export esistenti continuano a redigere password/hash/token.
- **UI**: dashboard standalone con pannello `Operator View & Checks` (`operator-view-panel`) che carica l'endpoint e mostra check/host/preview con `escapeHtml`; pagina eventi con `Credentials triage` (`credentials-summary-panel`, `/api/v1/events/credentials/summary`) e pulsante export JSON redatto nella dialog di dettaglio (`export-session-btn`, `/api/v1/export/sessions/{id}`). Sono verificati solo marker statici e sintassi JS; nessuno screenshot o browser reale osservato.
- **Test**: `test_estate_randomization.py` copre randomicità/coerenza, persistenza/0600, seed deterministico, sync API con successo/403 fail-closed, allineamento viste/camouflage/operator e marker UI. I test legacy sono stati adeguati ai valori dell'estate. Limiti: nessun rebuild live Docker/QEMU né test browser in questa sessione; niente TLS/DNS PTR/timing parity; credenziali e dati sono esche, non account reali; `dynamic_analysis` resta bloccato e non c'è dichiarazione GA.
