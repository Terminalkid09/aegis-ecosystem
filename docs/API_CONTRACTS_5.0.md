# Contratti API Brain 5.0 per console e sensori

Stato: 2026-12-25, branch `feat/brain` (worktree locale).
Ambito: solo `aegis-brain`. Nessuna modifica a frontend, agenti/sensori,
Kraken o migrazioni DB. I contratti sono additivi rispetto a C1/C4:
nessun campo rimosso, rinominato o cambiato di tipo; nessun nuovo campo
obbligatorio in request esistenti.

Base URL: `/api/v1`. Autenticazione utente: `Authorization: Bearer <JWT>`
oppure cookie httpOnly `aegis_token`. Gli errori applicativi mantengono
`{"detail": ...}`; sul 429 slowapi e' mantenuto anche il campo storico
`error` (vedi §1).

## 1. Sessione e rate limit — `GET /api/v1/auth/me`

La UI chiama questo endpoint a ogni reload per conoscere lo stato di sessione.
Risposta `200`:

```json
{"id": 1, "username": "analyst", "email": "analyst@example.test", "role": "analyst"}
```

Regole del contratto:

- `401`: sessione assente, scaduta o non valida. E' l'**unico** stato che
  significa "non autenticato".
- `429`: throttling transitorio per IP (`300/minute` di default,
  `AUTH_ME_RATE_LIMIT`). **Non e' un logout**: il token resta valido e altri
  endpoint autenticati continuano a rispondere `200`. Il client mostra attesa
  e riprova dopo `Retry-After`; non deve cancellare la sessione ne' redirigere
  al login.
- Header presenti su `200` e `429` quando il limiter e' stato applicato:
  - `X-RateLimit-Limit`: richieste consentite nella finestra (es. `300`);
  - `X-RateLimit-Remaining`: richieste rimaste (es. `299`, `0`);
  - `X-RateLimit-Reset`: epoch Unix in secondi del reset finestra;
  - `Retry-After`: secondi interi (`>= 1`) da attendere, **solo su 429**.
- Corpo `429`:

```json
{"error": "Rate limit exceeded: 300 per 1 minute",
 "detail": "Rate limit exceeded: 300 per 1 minute"}
```

`detail` allinea la risposta a C1; `error` resta per compatibilita' con i
client esistenti. La chiave e' l'IP client (`client_key`; `X-Forwarded-For`
usato solo con `RATE_LIMIT_TRUST_FORWARDED_FOR=true`). Con
`RATE_LIMIT_STORAGE_URI=redis://...` il contatore e' condiviso tra worker;
in assenza di storage configurato e' in memoria per processo.

Verifica live finale su uvicorn disposable (2026-12-25,
`raw/brain-phase3-auth-me-429-live-2026-12-25.json`): 305 richieste -> 300
`200` e 5 `429`; primo `429` alla richiesta 301 con `X-RateLimit-Limit: 300`,
`X-RateLimit-Remaining: 0`, `X-RateLimit-Reset` epoch e `Retry-After: 58`;
un endpoint autenticato diverso (`/auth/config`) ha risposto `200` subito dopo
il `429`, mentre un token non valido ha ricevuto `401` con
`{"detail": "Invalid token"}`. Unit/integration test:
`tests/test_rate_limit_headers.py` e
`tests/integration/test_auth.py::TestAuth::test_auth_me_rate_limit_contract_headers`.

Limite effettivo e storia: il vecchio limite era
`@limiter.limit("30/minute")` hardcoded in `app/api/v1/auth.py`; in fase 3 e'
stato sostituito intenzionalmente dalla costante hardcoded
`AUTH_ME_RATE_LIMIT = "300/minute"` in `app/core/rate_limit.py`. Non dipende
da variabili d'ambiente o configurazione: `RATE_LIMIT_STORAGE_URI` cambia
solo lo storage (memoria per processo o Redis condiviso), non il numero di
richieste. Il throttling e' per IP; molti utenti dietro lo stesso NAT
condividono il bucket. Il 429 e' transitorio e non e' un logout: la UI deve
rispettare `Retry-After` (o `X-RateLimit-Reset`) e non cancellare la sessione.

## 2. Triage: disposition, resolve e chiusura incidenti

### 2.1 Disposition del singolo alert

`GET /api/v1/telemetry/alerts/{alert_id}/disposition` — permesso `read`
(qualunque utente autenticato). `PATCH` — permesso `triage` (`analyst`,
`admin`). `user`/`viewer`/`auditor`/`responder` ricevono `403`.
L'alert e' bloccato con `FOR UPDATE` durante la scrittura.

Request `PATCH`:

```json
{
  "disposition": "false_positive",
  "reason": "Attivita' amministrativa pianificata verificata con il reparto IT",
  "evidence": {"ticket": "CHG-1234"},
  "expected_revision": 0
}
```

- `disposition` (obbligatorio): `true_positive | false_positive | inconclusive`
  (normalizzati: minuscolo, spazi/trattini -> `_`).
- `reason` (obbligatorio, dopo redazione minimo 3 caratteri, max 2000).
- `evidence` (opzionale): oggetto JSON sanificato, max 8192 byte.
- `expected_revision` (opzionale, intero >= 0): controllo ottimistico.

Risposta `200` (record corrente):

```json
{
  "alert_id": 42,
  "disposition": "false_positive",
  "previous_disposition": null,
  "revision": 1,
  "reason": "Attivita' amministrativa pianificata verificata con il reparto IT",
  "evidence": {"ticket": "CHG-1234"},
  "actor": {"id": 2, "username": "analyst", "role": "analyst"},
  "decided_at": "2026-12-25T12:00:00+00:00",
  "correction": false,
  "changed": true,
  "idempotent": false
}
```

Comportamento:

- Append-only in `AuditLog` (`action=alert_disposition`, `resource=alert`,
  `resource_id=<alert_id>`); la lettura ricava l'ultima voce dall'audit.
- Revisione incrementale; un replay identico dello stesso attore e' idempotente
  (`200` con `changed=false, idempotent=true`, nessuna nuova voce audit).
- Cambio di classificazione: `correction=true` e `previous_disposition`
  valorizzato; resta una nuova voce audit, la storia non viene cancellata.
- Non crea suppressioni, non cambia regole e **non** modifica `is_resolved`
  (`effect=none`, `suppression_created=false`, `rule_changed=false`,
  `resolved_changed=false`).
- `GET` senza disposition restituisce
  `{"alert_id": id, "disposition": null, "previous_disposition": null, "revision": 0, "reason": null, "evidence": null, "actor": null, "decided_at": null, "correction": false}`.

Errori: `404` alert inesistente; `422` valore/evidenza non validi;
`409` `{"detail": {"message": "disposition revision conflict: reload alert and retry", "current_revision": N}}`;
`403` permesso mancante.

### 2.2 Lista e dettaglio alert

`GET /api/v1/telemetry/alerts` (permesso `read`) include in ogni alert i campi
`disposition` (ultimo record o `null`, additivo C1) e `agent_hostname`.
`GET /api/v1/telemetry/alerts/{id}` include `disposition`, `remediations[]`
(con `id`, `action`, `target`, `status`, `executed_at`, `details`) e gli altri
campi esistenti. Gli alert espongono inoltre i campi additivi di aggregazione
`seen_count`, `dedup_key`, `first_seen` e `last_seen`: descrivono gli eventi
accorpati nell'alert e non la prevalenza di flotta (`evidence.prevalence`).

**Contratto paginazione/ricerca (AUD-29-04, additivo C1).** La risposta del
vecchio `GET /api/v1/telemetry/alerts` resta un array `List[AlertResponse]`.
Parametri:

- `severity` (opzionale): match esatto, come prima.
- `is_resolved` (opzionale, alias legacy `resolved`): stesso significato di
  prima; senza filtro sono restituiti tutti gli alert.
- `skip` intero >= 0 (default 0), `limit` intero 1..1000 (default 200).
  Valori fuori intervallo o non interi: `422`.
- `q` stringa max 200 caratteri (opzionale); `search` e' un alias accettato.
  Se `q` e' presente ha precedenza su `search`. La ricerca e' server-side,
  case-insensitive e per sottostringa letterale (i caratteri `%`, `_`, `\\`
  sono escapati) sui campi `process_name`, `process_path`,
  `parent_process_name`, `description`, `event_type`, `severity`,
  `mitre_tactic_id`, `mitre_technique_id`, `mitre_tactic_name`,
  `mitre_technique_name` e sull'`agent_hostname` dell'agente.
- I filtri (`severity`, `is_resolved`, ricerca) sono applicati al DB prima di
  `skip`/`limit`; l'ordinamento e' stabile `timestamp DESC, id DESC`.
- Header additivi sulla risposta del vecchio endpoint: `X-Total-Count`
  (totale esatto dei record filtrati), `X-Limit`, `X-Offset`.

Per la UI che preferisce un corpo JSON con il totale (e non dipende
dall'esposizione CORS degli header) e' disponibile il nuovo endpoint:

`GET /api/v1/telemetry/alerts/page` (permesso `read`), stessi parametri e
stessa semantica di ricerca/filtri/ordinamento. Risposta `200`:

```json
{"items": [/* AlertResponse */], "total": 123, "skip": 0, "limit": 50}
```

`items` contiene al massimo `limit` record della pagina, `total` e' il numero
esatto di record filtrati su tutte le pagine e non dipende da `skip`/`limit`.
`401` senza sessione valida; `422` per parametri invalidi; la lettura resta
consentita a ogni ruolo con permesso `read` (incluso `viewer`), mentre
resolve/disposition continuano a richiedere `triage` (`403` per viewer).

Esempio: `GET /api/v1/telemetry/alerts/page?is_resolved=false&severity=HIGH&q=older-needle&skip=50&limit=50`.

### 2.3 Resolve e riapertura

`PATCH /api/v1/telemetry/alerts/{alert_id}/resolve` — permesso `triage`.
Request `{"resolved": true}` (default `true`) o `{"resolved": false}`.

- `resolved=true` su alert aperto: consentito solo se **tutte** le
  `RemediationAction` registrate per l'alert hanno stato verificato
  (`ok | success | verified`). In caso contrario `409` con `detail` che elenca
  i blocker (es. `Cannot resolve alert with unverified remediation: alert=...
  action=... status=queued; ...`) e audit `resolve_alert` con
  `outcome=refused_unverified_remediation`.
- `resolved=false` su alert chiuso: riapertura, rimuove l'eventuale cooldown
  anti-storm dell'ingest; `outcome=reopened`.
- Nessuna mutazione implicita di alert simili, nessun kill, nessuna soppressione:
  i campi legacy `triage_muted_seconds` e `process_killed` restano nella
  risposta con valore `0` / `false`.
- La risposta e' l'alert aggiornato (`ResolveAlertResponse`).

Disposition e resolve sono indipendenti: una disposition non risolve e un
resolve verificato non imposta la disposition. Il dettaglio del comportamento
e le prove sono in `docs/benchmarks/5.0/brain-resolve-truth.md`.

### 2.4 Incidenti

`PATCH /api/v1/soc/incidents/{incident_id}` — operatore `analyst`/`admin`.
`status` ammessi da `INCIDENT_STATUSES`; per `resolved`/`closed` il Brain
rifiuta con `409` se esiste un alert collegato non risolto oppure una
remediation non verificata, con audit
`incident_update`/`outcome=refused_unverified_closure`. `assignee_id: null`
rimuove l'assegnatario. `note` (max 2000) e' audit `incident_note`.

### 2.5 Flows: paginazione e totale (AUD-29-18)

`GET /api/v1/flows` (permesso `read`) accetta `hours` 1..720 (default 24),
`limit` 1..500 (default 200), `offset` intero >= 0 (default 0) e i filtri
`src_ip`, `dst_ip`, `exporter`, `flow_sensor`. Valori fuori intervallo:
`422`; senza sessione: `401`.

Risposta `200` (chiavi esistenti mantenute, campi additivi):

```json
{"count": 20, "total": 55, "offset": 0, "limit": 20, "flows": [/* FlowOut */]}
```

- `count` e' il numero di righe nella pagina corrente; `total` e' il numero
  esatto di flow che rispettano la finestra `hours` e tutti i filtri, su tutte
  le pagine; `offset` e `limit` sono i valori applicati.
- Ordinamento stabile `timestamp DESC, id DESC`; filtri e finestra temporale
  sono applicati prima di `offset`/`limit`.
- I record restano metadata-only (C2): nessun payload, contenuto o PCAP.
- I consumer esistenti che leggono `{count, flows}` continuano a funzionare;
  la UI puo' usare `total` per il pager e `offset` per la pagina successiva.

## 3. Remediation e ACK (lato Brain, nessuna esecuzione su host)

Azioni di remediation: `kill_process`, `kill_process_tree`, `block_ip`,
`block_ip_temporal`, `isolate_host`, `deisolate_host`, `release_host`,
`quarantine_binary`, `eradicate`, `webhook`, `verify`, `collect_ioc`,
`remove_persistence`, `dns_sinkhole`, `update_agent` (rischio e precondizioni
in `ACTION_RISK` / `POST /api/v1/soar/playbooks/{id}/dry-run`).

Stati e significato:

- `pending_approval`: richiesta creata dal gate di autonomia, nessun comando
  accodato; attende una decisione esplicita `analyst`/`admin`.
- `rejected`: richiesta rifiutata, nessun comando accodato; resta bloccante.
- `queued`: comando accodato, **non** eseguito ne' verificato.
- `ok | success | verified`: esito positivo verificato (ACK agente o 2xx
  webhook); e' l'unico insieme che sblocca il resolve.
- `failed | unsupported | timeout | rollback | ...`: esito negativo o non
  verificato; resta bloccante.
- `completed` non viene piu' usato per una catena solo accodata.
- `unsupported`: azione sconosciuta, nessun comando inviato.

Garanzie implementate:

- Ogni comando accodato ha un `delivery_id` generato dal chiamante
  (`enqueue_command(..., delivery_id=...)`); il Brain salva in Redis
  `aegis:commands:delivery:<id>` -> `{remediation_id, alert_id, agent_id}`
  (TTL 7 giorni). Il valore di ritorno pubblico di `enqueue_command` resta
  invariato.
- `eradicate` viene diviso in una riga `RemediationAction` per sotto-comando;
  lo stato aggregato e' `failed` se almeno un invio fallisce, altrimenti
  `queued`. Una catena parzialmente accodata non e' mai `completed`.
- Webhook: `verified` solo per risposta HTTP 2xx; errori/timeout -> `failed`.
- Auto-remediation (`redis_consumer`): azione sconosciuta -> `unsupported`
  senza inviare comandi; enqueue fallito -> `failed`; enqueue riuscito ->
  `queued` con binding del `delivery_id`; audit `auto_remediation`. Per
  `kill_process` (high, non reversibile) l'opt-in della regola produce solo
  `pending_approval`; il comando `KILL_PROCESS` parte solo dopo approvazione
  esplicita `analyst`/`admin`.
- Playbook: `PlaybookExecution.status` (`pending_approval`/`rejected`/
  `running`/`completed`/`failed`/`dry_run`) e righe remediation riflettono
  l'esito reale dell'accodamento; `completed` dell'execution non significa
  remediation verificata e non sblocca il resolve.

### 2.5 Flows: paginazione e totale (AUD-29-18)

`GET /api/v1/flows` (permesso `read`) accetta `hours` 1..720 (default 24),
`limit` 1..500 (default 200), `offset` intero 0..9223372036854775807 (limite
BIGINT PostgreSQL; default 0) e i filtri `src_ip`, `dst_ip`, `exporter`,
`flow_sensor` (stringhe senza NUL/caratteri di controllo). Valori fuori
intervallo o filtri con caratteri di controllo: `422`; senza sessione: `401`.

Risposta `200` (chiavi esistenti mantenute, campi additivi):

```json
{"count": 20, "total": 55, "offset": 0, "limit": 20, "flows": [/* FlowOut */]}
```

- `count` e' il numero di righe nella pagina corrente; `total` e' il numero
  esatto di flow che rispettano la finestra `hours` e tutti i filtri, su tutte
  le pagine; `offset` e `limit` sono i valori applicati.
- Ordinamento stabile `timestamp DESC, id DESC`; filtri e finestra temporale
  sono applicati prima di `offset`/`limit`.
- I record restano metadata-only (C2): nessun payload, contenuto o PCAP.
- I consumer esistenti che leggono `{count, flows}` continuano a funzionare;
  la UI puo' usare `total` per il pager e `offset` per la pagina successiva.

### 3.1 ACK agente — `POST /api/v1/telemetry/commands/ack`

Autenticazione agente (stessa dipendenza `get_current_agent` dei comandi).
Request:

```json
{
  "command": "KILL_PROCESS",
  "status": "ok",
  "details": "pid 4242 terminated",
  "alert_id": 42,
  "delivery_id": "b7d1c3..."
}
```

- `command` obbligatorio; `status` default `ok`; `details` max 2000;
  `alert_id` e `delivery_id` opzionali (additivi).
- Correlazione: se `delivery_id` e' noto, aggiorna **solo** la riga mappata,
  dopo verifica che `agent_id` coincida e, se presente, che `alert_id` non
  contraddica la mappa. Conflitto, proprietario mancante o riga mappata
  inesistente -> nessuna scrittura e nessun fallback (log warning); il
  fallback euristica si applica solo quando `delivery_id` non ha una mappa.
- Fallback per agenti senza `delivery_id` noto: cerca le remediation
  dell'`alert_id` limitate all'agente autenticato e sceglie quella coerente
  con il comando (`_ACK_COMMAND_ACTIONS`), preferendo le non ancora verificate.
  Non aggiorna righe `pending_approval`, `rejected`, `unsupported` o
  `blocked`, ne' righe di azione diversa dal comando; un comando non mappato
  non modifica remediation.
- Audit `remediation_ack` con `previous_status`, `status`, `delivery_id`,
  `matched_by` (`delivery_id` | `alert_agent_heuristic`), `remediation_id`,
  `command`, `agent_id`.
- L'ACK **non risolve** l'alert; aggiorna anche `agent.isolated` per
  `ISOLATE_HOST`/`DEISOLATE_HOST` con `status=ok`, e riconcilia policy, decoy
  e `repoint` come prima.
- Risposta:

```json
{"status": "acked", "command": "KILL_PROCESS", "agent_id": "<uuid>"}
```

### 3.2 Lettura remediation

`GET /api/v1/telemetry/remediations?limit=20` (utente autenticato):
lista di `{id, alert_id, action, target, status, executed_at, details}`.
`GET /api/v1/telemetry/alerts/{id}` restituisce le stesse righe in
`remediations[]`.

### 3.3 Gate di autonomia e approvazione

Decisione di prodotto recepita: nessuna auto-esecuzione di default;
auto-esecuzione solo con opt-in esplicito per azioni circoscritte e
reversibili; approvazione esplicita e auditabile per azioni ad alto impatto;
alert risolto solo dopo verifica dell'esito. Dettagli e prove in
`docs/benchmarks/5.0/brain-autonomy-approval-gate.md`.

Classificazione (`evaluate_action_autonomy`):

- `autonomy="recommended"` (default) -> `decision="require_approval"`,
  `reason="default_recommended"`; nessuna esecuzione automatica.
- `autonomy="auto"` -> `decision="allow_auto"` solo se l'azione e' nel
  catalogo `ACTION_RISK`, ha rischio `low`/`medium` e `reversible=true`.
- `autonomy="auto"` su azione `high`/`critical`, non reversibile o sconosciuta
  -> `decision="require_approval"`, `reason="action_not_auto_eligible"`
  (fail-closed).
- Azione sconosciuta -> rischio `critical`, `approver="admin"`,
  `reversible=false`, mai auto. Valore `autonomy` non valido o corrotto ->
  trattato come `recommended`.
- Auto ammesse solo con opt-in: `webhook`, `verify`, `collect_ioc`,
  `deisolate_host`, `release_host`, `quarantine_binary`, `dns_sinkhole`,
  `block_ip_temporal`, `update_agent`. Richiedono sempre approvazione:
  `kill_process`, `kill_process_tree`, `remove_persistence`, `block_ip`,
  `isolate_host`, `eradicate` e ogni azione sconosciuta.

Playbook:

- `POST /api/v1/soar/playbooks` accetta `actions[].autonomy` opzionale
  (`recommended` di default); `auto` su azione non eleggibile -> `422`.
  Le azioni esistenti e i client che non inviano il campo restano
  `recommended`.
- `GET /api/v1/soar/playbooks` aggiunge per ogni azione `autonomy, risk,
  reversible, approver, auto_eligible` (additivo).
- `GET /api/v1/soar/playbook-executions` aggiunge `triggered_by` e `approval`
  (additivo); `approval` e' `null` se non gestita dal gate.
- Trigger automatico o chiamata manuale: se tutte le azioni
  sono `allow_auto`, esegue una sola volta (idempotenza Redis per
  playbook+alert) e registra `playbook_action_result` con decisione
  `auto_opt_in`. Se almeno un'azione richiede approvazione, non esegue nulla:
  crea `status="pending_approval"` con `approval={decision:"pending",
  required_approver, requested_by, requested_at}` e `result.actions` con i
  metadati, e registra audit `playbook_approval` (`event=requested`).
- `POST /api/v1/soar/playbooks/{playbook_id}/dry-run` resta senza effetti e
  non esegue azioni.

`POST /api/v1/soar/playbook-executions/{execution_id}/approval`:

- Auth: `analyst` o `admin`; solo `admin` se almeno un'azione richiede
  `approver="admin"` (inclusa ogni azione sconosciuta). `viewer`, `user`,
  `auditor`, `responder` -> `403`.
- Body: `{"decision":"approved"|"rejected","reason":"..."}` (`reason`
  opzionale, max 500).
- Errori: `403` ruolo non autorizzato; `404` execution assente; `409` stato
  non `pending_approval` o decisione opposta a una gia' registrata; `422`
  decisione non valida.
- `200`: execution con `id, playbook_id, alert_id, triggered_by, status,
  approval, result, started_at, completed_at`.
- Transizioni: `pending_approval` + `rejected` -> `rejected`; `approved` ->
  `running` -> `completed|failed`; nessuna esecuzione parte prima della
  decisione. Idempotenza: stessa decisione ripetuta -> `200` senza nuova
  esecuzione, comando o audit; decisione opposta dopo una decisione -> `409`.
- Audit `playbook_approval` (`event=decided`, `decision`, `actor`,
  `reason`, `playbook_id`, `alert_id`, `actions[]`) e
  `playbook_action_result` (`decision=approved`, `actor`, `status`,
  `results[]{action_type,target,risk,reversible,status,command,delivery_id}`).

`POST /api/v1/telemetry/remediations/{remediation_id}/approval`:

- Stessa auth, body, errori (`403`/`404`/`409`/`422`) e idempotenza.
- `200`: remediation (`id, alert_id, action, target, status, executed_at,
  details`). Da `pending_approval`: `rejected` -> `rejected`; `approved` ->
  accoda il comando e porta a `queued` (o `failed` se la coda non e'
  disponibile). Solo `queued` o successivo ACK verificato cambia lo stato;
  `queued` non e' verificato e non sblocca il resolve.
- Audit `auto_remediation_approval` (`resource="alert"`,
  `resource_id=<alert_id>`, `decision`, `actor`, `reason`,
  `remediation_id`, `action`, `target`, `risk`, `reversible`,
  `required_approver`, `result_status`, `delivery_id`).
- Lettura: `GET /api/v1/telemetry/remediations` e
  `GET /api/v1/telemetry/alerts/{id}` espongono gli stessi campi, inclusi gli
  stati `pending_approval` e `rejected`.

Audit filtrabile con `GET /api/v1/audit/logs?action=playbook_approval` (o
`playbook_action_result`, `auto_remediation_approval`); il filtro per
`resource_id` resta lato client perche' l'endpoint audit non lo supporta.

Resolve: invariato. `resolved=true` risponde `409` con
`outcome=refused_unverified_remediation` finche' esiste una remediation non
verificata (`pending_approval`, `rejected`, `queued`, `failed`, `timeout`,
`rollback`, ...). Solo `ok|success|verified` sblocca; `queued` e `completed`
dell'execution non chiudono l'alert.

## 4. SIEM e ingest

### 4.1 Endpoint

| Metodo e path | Auth | Uso |
|---|---|---|
| `GET /api/v1/ingest/catalog` | utente (`read`) | parser supportati e alias |
| `GET /api/v1/ingest/sources` | utente (`read`) | stato sorgenti e ultimo esito |
| `POST /api/v1/ingest/sources` | permesso `deploy` | registra/aggiorna sorgente |
| `POST /api/v1/ingest/test` | utente (`read`) | prova parser senza salvare |
| `POST /api/v1/ingest/{source}?parser=<nome>` | `X-Api-Key` o Bearer | ingerisce uno o piu' eventi |
| `POST /api/v1/ingest/kraken` | API key globale o chiave con `source=kraken` e scope `kraken:write` | ingest dedicato Kraken |
| `GET /api/v1/ingest/stats?hours=24` | utente (`read`) | totali, severita', sorgenti, detection |
| `GET /api/v1/ingest/pipeline` | utente (`read`) | salute listener, limiti, dedup |
| `GET /api/v1/ingest/detection-coverage` | utente (`read`) | regole Sigma/correlazione eseguibili |

`source` e' il nome della sorgente; se e' un parser noto viene usato come
parser, altrimenti auto-detection (o forzare `?parser=`). Per syslog inviare
una stringa JSON con righe RFC5424/RFC3164 separate da `\n`, oppure un oggetto
con `message`; `Content-Type: application/json`.

Risposta `200` di ingest (campi esistenti, additivi):

```json
{
  "source": "edge-fw", "parser": "syslog", "detected_by": "source",
  "unparsed": 0, "truncated": 0, "errors": [],
  "accepted": 100, "duplicates": 0, "stored": 100, "alerts": 0,
  "sigma": 0, "correlation": 0, "alert_ids": []
}
```

- `accepted`: eventi riconosciuti dal parser; `duplicates`: gia' visti nella
  finestra dedup; `stored`: righe persistite; `truncated`: eventi oltre
  `SIEM_MAX_EVENTS_PER_REQUEST` (default 5000).
- `422`: payload ricevuto ma nessun evento interpretabile
  (`detail={message, source, parser, unparsed, errors}`).
- `503`: SIEM disabilitato o eventi parsati ma store fallito.
- `401`: credenziali ingest mancanti; `403`: API key revocata o non
  autorizzata per quella sorgente.

Limiti e semantica:

- Rate limit HTTP: `600/minute` sulla chiave dell'API key (o `user:<id>` con
  JWT), non sull'IP del proxy. Su `429` valgono gli stessi header del §1.
  Verificato live: 600 `200` consecutivi e `429` alla richiesta 601 con
  `Retry-After` e `X-RateLimit-*`.
- Dimensione massima payload grezzo: `MAX_RAW_CHARS` (8192).
- Deduplica: chiave Redis per evento (default TTL 86400 s), fail-open se Redis
  non raggiungibile. Replay identico verificato: `accepted=100, stored=0,
  duplicates=100`.
- Listener syslog UDP/TCP: `SYSLOG_ENABLED` (default off), bind
  `127.0.0.1:28082` nella prova; coda limitata `MAX_QUEUE=20000`, batch 200
  eventi / finestra 1 s, rate limit per sorgente
  `SYSLOG_RATE_LIMIT_PER_MIN` (default 600). UDP e' best-effort: perdite di
  rete o drop coda non sono ritrasmesse; TCP offre consegna ordinata per
  connessione.
- `GET /api/v1/ingest/pipeline` espone `siem_enabled`, `dedup` (`backend`,
  `ttl_seconds`, `fail_open`, `in_batch`), `limits` (`max_events_per_request`,
  `max_raw_chars`, `retention_days`, `syslog_retention_days`) e `syslog`:
  `running`, `bind`, `udp`, `tcp`, `udp_error`, `tcp_error`, `queue_depth`,
  `queue_capacity`, `batch_size`, `batch_window_s`, `received`, `dropped`,
  `rate_limited`, `ingested`, `stored`, `alerts`, `errors`, `syslog_rows`.

Prova di carico disposable 2026-12-25 (`raw/brain-phase3-siem-load-2026-12-25.json`):

- HTTP: 30 richieste x 100 eventi = 3000 accettati/persistiti, 0 duplicati,
  0 alert; latenza richiesta p50 105.6 ms, p95 231.1 ms, p99 247.1 ms.
- UDP syslog: 3000 datagrammi inviati in 3.2 s + 100 righe TCP; listener
  `received=3100, stored=3100, dropped=0, rate_limited=0, errors=0`;
  visibilita' DB in 3.55 s; lag commit (created_at - tempo evento) medio
  0.132 s, p95 0.206 s, max 0.257 s.
- Rate limit listener e drop coda (`raw/brain-phase3-listener-limits-2026-12-25.json`):
  con limite 20/min e 100 datagrammi -> `received=100, rate_limited=80,
  dropped=80, stored=20`; con capacita' coda ridotta a 2 nel processo di prova
  e 50 datagrammi -> `received=50, dropped=46, stored=4`.
- Retention (`raw/brain-phase3-retention-2026-12-25.json`): preview
  `siem_events=2`, `syslog=1`; dry-run `purged=0`; lease Redis occupato ->
  purge schedulata `skipped`; purge confermata con backup verificato ->
  DROP della partizione vecchia + DELETE degli eventi scaduti nella partizione
  mista e in `syslog_events` nello stesso passaggio; eventi recenti mantenuti;
  audit `retention_purge` (username `system`, dettagli `cutoffs`, `purged`);
  seconda esecuzione idempotente (`0` righe rimosse).

Limiti: i numeri sopra sono di un singolo processo/VM locale, non un test di
scala o di rete reale; retention schedulata automatica spenta durante la prova.
La purge schedulata automatica senza backup verificato e' fail-closed: se
`BACKUP_DIR` manca, non contiene backup recenti o non e' leggibile, la purge
non cancella dati e l'esito resta `dry_run=True` con `error` (metrica
`aegis_retention_runs_total{outcome="skipped"}`).

### 4.2 SOC workbench e ingest health (UI 2027-01-02)

La pagina **SOC Workbench** usa gli endpoint esistenti `/api/v1/soc/...`:

- correlazione: `GET/POST /soc/correlation/rules`, `GET/PATCH /soc/correlation/rules/{id}`, `POST /soc/correlation/evaluate` (`dry_run` per l'anteprima, run reale bounded), `GET /soc/correlation/matches`;
- hunting: `GET/POST /soc/hunting/cases`, `GET/POST /soc/hunting/cases/{case_id}/schedules`, `PATCH /soc/hunting/schedules/{schedule_id}`, `POST /soc/hunting/schedules/{schedule_id}/run`, `GET /soc/hunting/schedules/{schedule_id}/runs`, `POST /soc/hunting/schedules/run-due`, `GET/POST /soc/hunting/cases/{case_id}/proposals`, `POST /soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition` (backtest obbligatorio per `approved`), `GET /soc/hunting/cases/{case_id}/proposals/{proposal_id}/transitions`;
- Log Sources: `GET /soc/ingest-health`, `GET /soc/ingest-health/history`, `GET /soc/ingest-health/slo`, `PUT/DELETE /soc/ingest-health/slo/{source_name}`, `POST /soc/ingest-health/snapshot`.

L'approvazione di una proposta non crea né attiva `CustomRule`; `run-due` e lo snapshot restano invocati solo su richiesta (nessun worker in background). I campi di aggregazione degli alert (`seen_count`, `dedup_key`, `first_seen`, `last_seen`) sono mostrati separatamente dalla prevalenza di flotta.

## 5. SentinelX e OSINT

### 5.1 SentinelX

- `GET /api/v1/sentinelx/rules` (utente autenticato): `{rules, providers}`;
  `providers` e' mappa nome provider -> booleano configurato, senza segreti.
- `PATCH /api/v1/sentinelx/rules/{rule_id}` — permesso `manage` (`admin`):
  aggiorna override; `404` regola assente, `422` configurazione non valida;
  audit `sentinelx.rule_update`.
- `GET /api/v1/sentinelx/verdicts?limit=50` (1..200): `{items}` con
  `id, timestamp, severity, agent_id, agent_hostname, process_name,
  event_type, description, is_resolved, evidence`. `evidence` include
  provenance/freshness/coverage/conflicts/degraded del verdetto.
- `GET /api/v1/sentinelx/proposals?limit=50` (1..200): `{items}` proposte
  draft; non vengono applicate automaticamente.

### 5.2 OSINT

- `GET /api/v1/osint/ip/{ip_address}?force=false` e
  `GET /api/v1/osint/domain/{domain}?force=false` — utente autenticato;
  `400` input non valido; cache hit restituisce
  `{cached: true, data: <report>}`, miss `{cached: false, data: <report>}`.
- `POST /api/v1/osint/batch` corpo `{"ips": [...]}` max 50; `400` oltre 50;
  risultato per IP `{cached, data}` oppure `{error: "Invalid IP"}`.
- `POST /api/v1/osint/enrich?ip=...`: `400` IP non valido; risposta
  `{status: "enrichment_scheduled", ip}` oppure `{status: "enriched", ip}`.
- `GET /api/v1/osint/history?limit=10` (1..100): `{items: [{query, source,
  created_at, cached_until}]}`.

Il report di fetch contiene `target`, `fetched_at`, `sources` (risposte per
provider, incluso `{"error": ...}`) e `provider_status` per provider
(`ok`, `missing`, `api_key_not_configured`, `rate_limited`, `auth_error`,
`not_found`, `provider_error`, `exception`, ...). I verdetti SentinelX
(`evaluate_ip_report` / `evaluate_domain_report`) usano:

```json
{
  "indicator": "203.0.113.10", "indicator_type": "ip",
  "label": "unknown | malicious | suspicious | known",
  "confidence": 0, "source": "osint | dns | none",
  "coverage": {"authoritative": ["virustotal", "abuseipdb"],
               "responded": [], "missing": ["virustotal", "abuseipdb"],
               "complete": false},
  "provenance": {
    "providers": {"virustotal": "missing", "abuseipdb": "missing", "shodan": "missing"},
    "origin": "unavailable", "fetched_at": null, "age_seconds": null,
    "cache_hit": false, "cached_until": null, "ttl_s": 86400, "stale": false
  },
  "freshness": {"origin": "unavailable", "fetched_at": null,
                "age_seconds": null, "cache_hit": false,
                "cached_until": null, "ttl_s": 86400, "stale": false},
  "degraded": true, "conflicts": [],
  "evidence": {"virustotal": null, "abuseipdb": null, "shodan": null}
}
```

Regole di verita': un provider mancante/down/timeout/rate-limited o un dato
stale non produce mai `known`; la copertura parziale da un solo provider
autorevole resta `unknown` con `degraded=true`; `known` richiede copertura
completa e dato fresco. Dettaglio completo, soglie, TTL, conflitti e
sanitizzazione errori in `docs/SENTINELX_OSINT.md`.

Limiti: nessuna chiamata live ai provider in questa sessione (nessuna
credenziale/quota autorizzata); il contratto e' verificato con test e stub.

## 6. Compatibilita' e cose da non assumere

- I payload dei sensori e il contratto wire C5 non cambiano; `delivery_id`
  nell'ACK e' opzionale e additivo. Il limite di enrollment (10/min per IP)
  non e' stato toccato.
- Nessun campo esistente rimosso/rinominato; nessuna nuova migrazione.
- `GET /telemetry/alerts` resta una lista (body invariato) e aggiunge solo
  `X-Total-Count`/`X-Limit`/`X-Offset` e i parametri `q`/`search`; il nuovo
  `GET /telemetry/alerts/page` e' la forma consigliata per la UI. `GET /flows`
  mantiene `count`/`flows` e aggiunge `total`/`offset`/`limit`.
- La UI non deve dedurre remediation eseguita da `completed`/`queued`: usare
  `status` verificato (`ok|success|verified`) e i blocker del resolve.
- Non mostrare `known`/clean OSINT quando `degraded=true` o `source=none`:
  mostrare invece provenienza, copertura e stato provider.
