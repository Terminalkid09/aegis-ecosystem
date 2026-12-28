# Brain ↔ Ember: risposta alle richieste contratto UI e coordinamento 25/50

Data: 2026-12-25
Branch: `feat/brain`, base `2ed66ba`
Ambito: supporto all'integrazione di Ember; solo documentazione Brain. Nessuna
modifica a API, schema DB, contratti esistenti, frontend, sensori/agenti, Kraken
o allo stack attivo su `127.0.0.1:13000`.

Fonti: [`docs/API_CONTRACTS_5.0.md`](../../API_CONTRACTS_5.0.md), codice reale
`sotto aegis-brain/app/**`, test esistenti (in particolare
`tests/test_rate_limit_headers.py`, `tests/integration/test_auth.py`,
`tests/integration/test_alert_disposition.py`, `tests/test_alert_resolve_truth.py`,
`tests/test_remediation_truth.py`) e richieste Ember in
`docs/benchmarks/5.0/ui-audit.md` (commit `51a2b2c`, `04628ea`, `0ec7c97`,
`c061d1c` su `feat/frontend`).

Stato delle verifiche: analisi di codice e test esistenti. In questa fase non
sono stati eseguiti test live, non si e' fatto push/merge/tag/deploy e non e'
stato toccato lo stack attivo. Le voci marcate "da codice" non sono una prova
live nuova.

## 1. Regole di compatibilita' e versioning

- Il contratto autorevole resta [`docs/API_CONTRACTS_5.0.md`](../../API_CONTRACTS_5.0.md).
  Non viene modificato mentre Ember lo consuma.
- Base URL `/api/v1`; nessun nuovo prefisso di versione in 5.0. I cambiamenti
  ammessi sono additivi (C1): nessun campo rimosso/rinominato/cambiato di tipo,
  nessun nuovo campo obbligatorio.
- Gli errori applicativi usano `{"detail": ...}`. Sul 429 del limiter slowapi
  resta anche il campo storico `error`.
- Ogni voce proposta da Ember ma non presente nel codice reale resta
  **non implementata / contract pending** finche' non viene approvata e
  documentata. La UI non deve consumare la forma proposta come se fosse un
  contratto esistente.

## 2. Riepilogo 1–13

| # | Richiesta Ember | Stato reale su `feat/brain` | Azione richiesta a Ember |
|---|---|---|---|
| 1 | Disposition + audit | **Implementata con forma diversa**: `GET/PATCH /api/v1/telemetry/alerts/{id}/disposition`, campi piatti, `reason` (non `rationale`), `disposition` (non `verdict`), `evidence` oggetto (non `evidence_refs[]`). Storico in `/api/v1/audit/logs`, non endpoint dedicato. | Usare il contratto reale §2.1; non usare `POST /api/v1/alerts/{id}/disposition` ne' forma annidata. |
| 2 | Timestamp evento/ricezione + timezone | **Non implementata come richiesta**. `AlertResponse` ha un solo `timestamp` (server-side, timezone-aware ISO); nessun `received_timestamp`/`event_timezone`. | Mostrare un solo timestamp; dual timestamp resta `contract pending`. |
| 3 | Provenance/raw links/rules/recommendation | **Parziale**. Esistono `evidence` (lista) e nel dettaglio `rule_id`, `confidence`, `telemetry`, `threat_reports[]` con `recommended_actions`/`osint_data`. Mancano `raw_event_id`, `raw_event_url`, `evidence_hash`, `sources[]`/`indicators[]` strutturati, `recommendation` oggetto. | Usare i campi esistenti con etichette oneste; il resto resta pending. |
| 4 | Correlation/dedup | **Non implementata su alert**. Esistono dedup/suppression interne, ma nessun campo `correlation_id`, `dedup_key`, `duplicate_of`, related ids/groups in `AlertResponse`. | Mantenere "No link in API"; non dedurre dal testo. |
| 5 | Per-alert sensor health | **Non implementata su alert**. `AlertResponse` non ha `sensor_mode`/`sensor_health`. `Agent` ha `status` derivato da `last_seen` e `capabilities` opache. | Non serializzare `unknown` come healthy; salute per-alert resta pending. |
| 6 | Verified remediation outcome | **Parziale**. Dettaglio alert e lista remediation con `id, action, target, status, verified, attested, resolution_satisfied, verification_basis, executed_at, details`; `/verify` registra solo `operator_attested` con evidenza obbligatoria; `verified` tecnico non e' ancora prodotto; `resolve` blocca con 409 finche' `resolution_satisfied` e' falso. Manca l'oggetto `remediation: {proposal_id, state, outcome, ...}`. | Usare i campi booleani e `verification_basis`; mostrare `attested` come attestazione umana (non badge verde di verifica tecnica); non dedurre successo da `ack_ok`/`queued`/`completed`/errori/rollback. |
| 7 | Agent last event + capabilities | **Implementata (additiva, 2026-12-27)**: endpoint reale `GET /api/v1/telemetry/agents` (non `/api/v1/agents`). Espone `last_seen`, `status`, `site`, `revoked`, `capabilities`, `last_event_at`/`last_event_type` (None se non osservato; type None nel fallback DB) e il campo additivo `detection_profile` con lo stato effettivo autorizzato lato server. `capabilities.sensor_mode` segue il set C5 `ebpf|fallback|etw|none` e payload >8192 B diventa marker di troncamento. | Consumare `/telemetry/agents` e i nuovi campi; `None` significa sconosciuto, non healthy; mostrare `detection_profile` come stato server-autorizzato, non come flag del client. |
| 8 | SentinelX provider health/provenance | **Implementata (additiva)**. `/sentinelx/rules` include `provider_health` per `virustotal`, `abuseipdb`, `shodan` e `dns` (`configured`, `requires_key`, `status`, `last_checked_at`, `last_success_at`, `last_error`, `timeout_s`) derivato da configurazione e report OSINT cache, senza chiamate esterne ne' segreti; `providers` booleani restano invariati. Verdicts e `data.sources`/`provider_status` restano come prima. | Usare `provider_health` per lo stato UI; `unknown` non significa healthy e `sources` resta una mappa. |
| 9 | Policy audit/device fields | **Parziale**. Presenti `state`, `approved_by`, `approved_at`, `applied_at`, `last_error`, `pending_target_state`, `rollback_token`; devices via `GET .../rules/{id}/devices`. Mancano `rolled_back_at`, `device_verification`, `audit_id`. | Usare campi reali + devices; audit/lifecycle derivato dai timestamp resta pending. |
| 10 | Telegram structured test + limiter 429 | **Implementata (additiva)**. `POST /telegram/test` (permesso `manage`, 5/min): 200 `{status, detail, delivered, provider_message_id, error_code, retryable}`, 502 `{detail, delivered, provider_message_id, error_code, retryable}`, con audit `telegram_test` senza token/chat. `/auth/me`: 300/min + header su 200/429 su `feat/brain`. Login: doppio throttle con forme di 429 diverse. | Gestire i campi additivi e il 502 strutturato; consegna reale non verificata senza token/chat autorizzati. |
| 11 | Pagination totals/offset | **Parziale**. `skip`/`limit` su alert, syslog/events, audit/logs; risposte bare array e nessun `total`/`has_more`. `/timeline` ha `hours/limit/sources` e envelope con `counts`/`items`, ma nessun `offset`. | Continuare con `skip`/`limit` e stato "API has no total"; total/offset pending. |
| 12 | Limiter headers/budget `/auth/me` e login | **`/auth/me` implementato su `feat/brain`**: 300/min, header su 200 e 429, `Retry-After` solo 429, 429 non e' logout. Login: limiter IP 10/min + throttle per-account. Immagine attiva su `:13000` puo' essere vecchia (30/min, senza header). | Non fare logout su 429; rispettare header se presenti e funzionare anche senza; il branch e' 300/min. |
| 13 | Seed agente stale/offline | **Non implementata**. Nessun endpoint fixture/seed. | Tenere BLOCKED; solo seed SQL manuale su DB disposable e autorizzato. |

## 3. Dettaglio puntuale

### 3.1 Disposition e audit

Endpoint reali:

- `GET /api/v1/telemetry/alerts/{alert_id}/disposition` — utente
  autenticato (`read`). Restituisce l'ultimo record o il default
  `{alert_id, disposition:null, previous_disposition:null, revision:0, reason:null, evidence:null, actor:null, decided_at:null, correction:false}`.
  `404` se l'alert non esiste.
- `PATCH /api/v1/telemetry/alerts/{alert_id}/disposition` — permesso `triage`
  (`analyst`, `admin`). `user`/`viewer`/`auditor`/`responder` ricevono `403`
  `{"detail":"Insufficient permissions"}`.

Request reale:

```json
{
  "disposition": "false_positive",
  "reason": "Attivita' amministrativa verificata con IT",
  "evidence": {"ticket": "CHG-1234"},
  "expected_revision": 0
}
```

- `disposition` obbligatoria: `true_positive | false_positive | inconclusive`
  (normalizza maiuscole, spazi e trattini in `_`).
- `reason` obbligatoria: dopo redazione minimo 3 caratteri, massimo 2000.
- `evidence` opzionale: oggetto JSON sanificato, massimo 8192 byte.
- `expected_revision` opzionale: intero `>= 0`.

Risposta `200` piatta:

```json
{
  "alert_id": 42,
  "disposition": "false_positive",
  "previous_disposition": null,
  "revision": 1,
  "reason": "Attivita' amministrativa verificata con IT",
  "evidence": {"ticket": "CHG-1234"},
  "actor": {"id": 2, "username": "analyst", "role": "analyst"},
  "decided_at": "2026-12-25T12:00:00+00:00",
  "correction": false,
  "changed": true,
  "idempotent": false
}
```

Comportamento:

- Audit append-only in `AuditLog` (`action=alert_disposition`,
  `resource=alert`, `resource_id=<alert_id>`).
- Revisione incrementale; replay identico dello stesso attore e stessi
  `disposition`/`reason`/`evidence` -> `200` con `changed=false`,
  `idempotent=true`, nessuna nuova riga audit.
- `correction=true` solo quando cambia la classificazione precedente; una
  modifica di sola motivazione/evidenza incrementa la revisione ma non e'
  `correction`.
- Nessuna soppressione, nessuna modifica di regole, nessun cambio di
  `is_resolved` (`effect=none` nell'audit).
- Errori: `404` alert assente; `409`
  `{"detail":{"message":"disposition revision conflict: reload alert and retry","current_revision":N}}`;
  `422` per valore/evidenza non validi (validazione Pydantic: lista di errori;
  validazione applicativa: `detail` stringa); `403` permesso mancante.
- Storico: non esiste `GET .../disposition/history`. Le voci sono leggibili da
  `GET /api/v1/audit/logs?action=alert_disposition&resource=alert&limit=...&skip=...`
  e filtrate lato client per `resource_id == String(alert_id)` (l'endpoint
  audit non filtra `resource_id`). Ogni voce contiene i dettagli della
  disposition e l'attore.

Mismatch rispetto alla proposta Ember #1: metodo e path (`PATCH` su
`/api/v1/telemetry/alerts/{id}/disposition`, non `POST /api/v1/alerts/{id}/disposition`),
nomi dei campi (`reason` non `rationale`, `evidence` non `evidence_refs[]`),
risposta piatta (non `disposition:{verdict,...}`), nessun `audit_id` nella
risposta, nessun endpoint history dedicato. La parte "false-positive non
sopprime" e' gia' garantita.

### 3.2 Timestamp alert

`AlertResponse` espone un solo `timestamp` (`datetime` timezone-aware,
serializzato ISO 8601 con offset). `Alert` non ha una colonna separata di
ricezione: per gli alert creati dalle regole statiche e da molti produttori il
valore e' il timestamp server-side del record alert. Alcuni produttori
(Sigma, correlazione, flow detection) salvano l'orario evento dentro
`evidence.event_time`, ma non e' un campo stabile di `AlertResponse`.

Non esistono `event_timestamp`, `received_timestamp` ne' `event_timezone`.
La richiesta Ember #2 e' **non implementata**: la UI puo' mostrare l'unico
`timestamp` con offset e indicare che la separazione evento/ricezione e'
`contract pending`.

### 3.3 Provenance, raw links, regole, raccomandazione

Disponibile realmente:

- `AlertResponse.evidence`: oggetto libero sanitizzato, presente gia' nella
  lista alert. Per le regole statiche contiene tra l'altro `process`,
  `identity` (firma, publisher, hash), `network`, `provenance`
  (`provenance`, `quality`, `sampling`), `rules[]` con `id`, `version`,
  `severity`, `confidence`, `description`, `mitre`, e contesto
  `prevalence`/`first_seen`/`last_seen`.
- Solo nel dettaglio `GET /api/v1/telemetry/alerts/{id}`: `rule_id` (derivato da
  `evidence.rules[0].id` o `evidence.rule_id`) e `confidence` (derivato da
  `evidence.rules[0].confidence`), oltre a `telemetry` (ultimo campione del
  dispositivo), `threat_reports[]` (`summary`, `confidence`,
  `recommended_actions`, `osint_data`, `ai_analysis`,
  `is_auto_generated`, `created_at`) e `remediations[]`.
- `evidence` varia per produttore: non tutti gli alert hanno `rules[]` o
  `recommended_actions`; la UI deve degradare a `unknown`/assente.

Non disponibili: `raw_event_id`, `raw_event_url` o route stabile dell'evento
grezzo, `evidence_hash` + algoritmo, identita' normalizzata source/sensor,
lista strutturata di indicatori con stato/versione, oggetto
`recommendation:{action, rationale, confidence?, source?}`. La richiesta #3 e'
quindi parzialmente coperta; la parte mancante resta **contract pending**.

### 3.4 Correlation/dedup

Brain ha dedup e suppression interne al pipeline eventi (`event_dedup`,
cooldown Redis), ma `AlertResponse` e il dettaglio alert non espongono
`correlation_id`, `dedup_key`, `duplicate_of`, `related_event_ids[]`,
`related_alert_ids[]` ne' group counts. Il `correlation_id` presente nel
logging applicativo e' un ID di richiesta, non un ID di correlazione alert.
La richiesta #4 e' **non implementata**.

### 3.5 Per-alert sensor health

`AlertResponse` non ha `sensor_mode`, `sensor_health`, reason o last_seen del
sensore al momento dell'evento. Non esiste un campo per-alert da mostrare.
`GET /api/v1/telemetry/agents` espone lo stato flotta derivato da `last_seen`:
`online` (<15 min), `stale` (15 min–24 h), `offline` (>24 h), `unknown` (mai
visto), `revoked` (certificato revocato); `capabilities` e' un valore opaco
riportato da heartbeat/report. Questi dati sono di flotta, non salute del
sensore per singolo alert. La richiesta #5 e' **non implementata**; la UI deve
mantenere `unknown` quando il campo non c'e'.

### 3.6 Esito remediation: attestazione umana distinta da verifica tecnica

Endpoint reali:

- `GET /api/v1/telemetry/alerts/{id}` include `remediations[]` con
  `id, action, target, status, verified, attested, resolution_satisfied,
  verification_basis, executed_at, details`.
- `GET /api/v1/telemetry/remediations?limit=20` restituisce gli stessi campi
  piu' `alert_id`.
- `POST /api/v1/telemetry/remediations/{id}/verify` (permesso `triage`:
  analyst/admin; viewer/responder 403) registra **solo** l'attestazione umana
  `operator_attested` con evidenza obbligatoria target-bound/fresca. Non
  produce mai lo stato tecnico `verified`; `verified` resta riservato a una
  futura verifica indipendente del dispositivo.
- `PATCH /api/v1/telemetry/alerts/{id}/resolve` con `{"resolved": true|false}`
  (permesso `triage`): `resolved=true` e' rifiutato con `409` se una qualsiasi
  remediation dell'alert non ha `resolution_satisfied=true` (solo
  `operator_attested` o `verified`); `resolved=false` riapre l'alert. La
  risposta e' `ResolveAlertResponse` con campi legacy
  `triage_muted_seconds=0`, `process_killed=false`; l'audit `resolve_alert`
  contiene `remediation_evidence` con i campi sopra. Il dettaglio del contratto,
  degli errori e degli esempi JSON e' nella sezione 7.2.

`ack_ok` (ACK agente o webhook 2xx) significa esecuzione registrata, non esito
verificato. `queued`, `pending_approval`, `rejected`, `unsupported`,
`completed`, `executed`, `failed`, `timeout`, `rolled_back`, `offline`, `error`,
`denied` e i legacy `ok`/`success` non sbloccano il resolve. `verified`
(`verification_basis="independent_technical"`) non e' prodotto da alcun
endpoint pubblico attuale; `operator_attested`
(`verification_basis="operator_attestation"`) e' l'attestazione umana che
sblocca il resolve mostrandola come tale. Non esistono `proposal_id`, `state`,
`outcome_evidence_ref`, `actor`, `updated_at`, `audit_id` dentro un oggetto
`remediation`. Il collegamento alert→proposal non e' un campo di
`AlertResponse`; le proposte SentinelX nascono come `PolicyRule` draft e
l'eventuale `evidence.proposed_rule_id` riguarda il verdetto/alert SentinelX,
non un oggetto remediation per-alert. La richiesta #6 resta **parzialmente
coperta**; la forma proposta resta pending.

### 3.7 Agenti: last event e capabilities

Endpoint reale: `GET /api/v1/telemetry/agents` — utente autenticato. Query:
`active_only` (default `false`), `include_demo` (default `false`), `site`,
`limit` (1..1000, default 100). Restituisce una lista di `AgentResponse`:

`agent_id, hostname, ip_address, os_type, agent_type, agent_version, isolated,
is_demo, last_seen, last_event_at, last_event_type, site, status, revoked,
capabilities, detection_profile`.

- `status` e' calcolato da `last_seen` con `agent_status(...)`, con override
  `revoked`.
- `last_event_at`/`last_event_type` sono valorizzati post-commit per evento
  accettato (report, batch metrico, consumer Redis) con puntatore Redis
  atomico che non regredisce su eventi vecchi/duplicati. Se Redis e' assente
  o la chiave manca, `last_event_at` cade su `max(Telemetry.timestamp)` e
  `last_event_type` resta `None`. Agenti senza eventi: entrambi `None`.
- `capabilities` viene aggiornato da heartbeat e report quando e' dict/list;
  `sensor_mode` accetta solo `ebpf|fallback|etw|none` (normalizzato
  minuscolo, valori invalidi rimossi; accettato anche top-level heartbeat) e
  oltre 8192 B diventa `{"truncated": true, "note": "oversize>8192B"}`.
- `detection_profile` e' un oggetto additivo, sempre presente e con default
  sicuro: `{"profile": "standard", "authorized_by": null, "user_id": null,
  "reason": "", "updated_at": null}`. Per un agente con profilo `dev`
  autorizzato lato server, `authorized_by`, `user_id`, `reason` e
  `updated_at` riportano i metadati della transizione; metadata mancanti o
  malformati falliscono chiusi su `standard` (i campi opzionali errati vengono
  sanitizzati in `null`/vuoto, mai esposti come autorizzativi). Il marker
  `capabilities.detection_profile` inviato dal client non attiva `dev`.
  La lettura e' disponibile a qualsiasi utente autenticato (stesso `get_current_user`
  della lista agenti; 401 senza token, nessun nuovo permesso) e non muta
  `Agent.meta` ne' scrive record di audit.
- Il filtro `site` ora e' applicato prima di `limit`.
- `/api/v1/agents` non e' montato: un client che lo chiama non segue il
  contratto Brain.

La richiesta #7 e' **coperta** sul lato Brain (path reale `/telemetry/agents`
con campi last-event, capabilities normalizzate e lettura additiva
`detection_profile`; dettaglio in §7.1).

**Compatibilita', rollout e rollback (proposta, 2026-12-27):** audit su base
`2a98e9c` con fix `bff7953`. Agenti legacy restano accettati senza campi nuovi;
capabilities legacy preservate senza default `sensor_mode`; nessuna migrazione
DB; Redis e' opzionale con timeout 2 s e fallback DB
(`max(Telemetry.timestamp)`, `last_event_type=None`); duplicati/eventi vecchi
non regrediscono il last-event. Rollout consigliato: Brain prima, agenti
invariati, verifica `/api/v1/telemetry/agents` con `null` = sconosciuto (non
healthy, non liveness). Rollback: revert `bff7953`, nessuno schema da
ripristinare; chiavi Redis `aegis:agent_last_event:*` effimere e ignorate dalla
versione precedente (pulizia operatore opzionale). Dettaglio in
`docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 17. I campi 25/50
restano una proposta non approvata e non sono implementati.

### 3.8 SentinelX e OSINT

SentinelX:

- `GET /api/v1/sentinelx/rules` — `{rules, providers}`; `providers` e' una
  mappa `virustotal|abuseipdb|shodan -> bool` (configurato o no), senza
  segreti.
- `PATCH /api/v1/sentinelx/rules/{rule_id}` — permesso `manage` (`admin`);
  `404` regola assente, `422` configurazione non valida; audit
  `sentinelx.rule_update`.
- `GET /api/v1/sentinelx/verdicts?limit=50` (1..200) — `{items}` con
  `id, timestamp, severity, agent_id, agent_hostname, process_name,
  event_type, description, is_resolved, evidence`. Per gli alert generati da
  SentinelX, i dati di verdetto sono in `evidence.verdict`
  (`label, confidence, source, evidence, coverage, provenance, freshness,
  degraded, conflicts`) e in `evidence` ci sono anche `sentinelx_rule_id`,
  `indicator`, `indicator_type`, `context`; non c'e' un array top-level
  `sources[]`.
- `GET /api/v1/sentinelx/proposals?limit=50` (1..200) — `{items}` proposte
  `PolicyRule` draft (`id, action, selector, value, match, ttl_s, scope,
  reason, incident_id, ticket_ref, state, provider, target_type, target,
  target_label, created_by, created_at, updated_at, expires_at, last_error`);
  non vengono applicate automaticamente. Non ci sono `audit_id` ne' campi di
  approvazione espliciti nella risposta proposta.

OSINT:

- `GET /api/v1/osint/ip/{ip_address}?force=false` e
  `GET /api/v1/osint/domain/{domain}?force=false` — utente autenticato;
  `400` input non valido; risposta `{cached: bool, data: <report>}`. Il report
  in `data` contiene `target`, `fetched_at`, `sources` (mappa per provider,
  con `{"error": ...}` esplicito in caso di errore) e `provider_status`
  (mappa provider -> `ok` oppure codice d'errore come `missing`,
  `api_key_not_configured`, `rate_limited`, `auth_error`, `not_found`,
  `provider_error`, `exception`). Su cache hit `data` puo' includere
  `_cache` (`hit, cached_until, created_at, age_seconds`).
- `POST /api/v1/osint/batch` corpo `{"ips":[...]}` max 50; `400` oltre 50;
  risultato per IP in `results` come `{cached, data}` oppure
  `{"error":"Invalid IP"}`.
- `POST /api/v1/osint/enrich?ip=...`; `400` IP non valido; risposta
  `{status:"enrichment_scheduled", ip}` o `{status:"enriched", ip}`.
- `GET /api/v1/osint/history?limit=10` (1..100) — `{items:[{query, source,
  created_at, cached_until}]}`.

`GET /api/v1/sentinelx/rules` include ora anche `provider_health`, mappa per
`virustotal`, `abuseipdb`, `shodan` e `dns` con `provider`, `configured`,
`requires_key`, `status`, `last_checked_at`, `last_success_at`, `last_error` e
`timeout_s`. Lo stato deriva dalla chiave configurata e dagli ultimi report
OSINT in cache (`unknown` se configurato ma mai usato, `missing` se la chiave
manca, altrimenti `ok` o il codice d'errore sanitizzato); non esegue chiamate
ai provider e non espone segreti. Il timeout resta 10 s per i provider con
chiave e 2 s per DNS; non sono esposti `freshness_ttl_s`, `cache_age_s` o
`rate_limit`. `data.sources` resta una mappa. La richiesta #8 e' coperta nella
parte di stato per-provider senza chiamate live; provider reali e quota restano
un gate operativo `BLOCKED`.

### 3.9 Policy: campi audit e device

Route canoniche: `/api/v1/firewall/rules`, `/api/v1/dns/rules`; le route
legacy `/api/v1/policy/rules` restano alias. Permessi: lettura autenticata;
creazione/dry-run `rules` (`analyst`, `admin`); approvazione/apply/rollback
`manage` (`admin`).

`_rule_out` (lista, dettaglio, risposta operazioni) include:

`id, created_by, created_at, updated_at, action, selector, value, match,
ttl_s, scope, reason, incident_id, ticket_ref, state, provider, target_type,
target, force_shared_ip, nonce, approved_by, approved_at, applied_at,
expires_at, rollback_token, pending_target_state, last_error` e, quando
risolvibile, `target_label`.

Non include `rolled_back_at`, `device_verification` ne' `audit_id`. Lo stato
`rolled_back` e' in `state`; `updated_at`/`approved_at`/`applied_at`/`last_error`
sono i campi disponibili. Le transizioni sono registrate internamente in
`PolicyTransition`, ma non c'e' un endpoint API che le esponga o restituisca un
`audit_id` nella regola.

`GET /api/v1/{firewall|dns|policy}/rules/{rule_id}/devices` (utente
autenticato; `404` regola assente) restituisce le righe dispositivo:

`device_id, status, applied_ruleset_hash, detail, command, updated_at,
confirmed_at`, piu' `device_label`/`os_type` quando il device e' un agente
risolvibile. Per regole provider senza righe dispositivo viene restituita una
riga sintetica con `device_id` del provider/brain-host e stato derivato. Questo
e' il posto reale per l'esito target/dispositivo; non e' un campo
`device_verification` dentro la regola.

La richiesta #9 e' **parzialmente coperta**; `rolled_back_at`,
`device_verification`, `audit_id` restano pending.

### 3.10 Telegram e limiter sessione

Telegram:

- `GET /api/v1/telegram/settings` (limiter 30/min) restituisce `enabled,
  chat_id, min_severity, heartbeat_minutes, bot_token_configured, origins`.
  Il token non viene mai restituito; `bot_token_configured` e' booleano.
- `PUT /api/v1/telegram/settings` (limiter 10/min, permesso `manage`) salva i
  campi non segreti; `403` per permesso mancante, `400` per valori non validi.
- `POST /api/v1/telegram/test` (limiter 5/min, permesso `manage`):
  - successo `200`: `status, detail, delivered, provider_message_id,
    error_code, retryable` (es. `delivered=true`, `error_code=null`);
  - errore invio/configurazione `502`: gli stessi campi additivi con
    `delivered=false`, codice classificato (`invalid_request`, `unauthorized`,
    `forbidden`, `not_found`, `rate_limited`, `provider_unavailable`,
    `timeout`, `network_error`, `token_missing`, `chat_id_missing`, `client_error`,
    `send_failed`) e `retryable`;
  - permesso mancante `403`: `{"detail":"Insufficient permissions"}`.
- Ogni tentativo scrive audit `telegram_test` con
  `{delivered, provider_message_id, error_code, retryable}` senza token ne'
  chat id. Gli errori provider e i log redigono il token. `GET /settings` non
  espone segreti. La consegna reale non e' verificata senza token/chat
  autorizzati.

Sessione/rate limit:

- Su `feat/brain`, `GET /api/v1/auth/me` usa `AUTH_ME_RATE_LIMIT = "300/minute"`
  hardcoded, chiave IP client (`X-Forwarded-For` solo con
  `RATE_LIMIT_TRUST_FORWARDED_FOR=true`). Su 200 e 429 sono presenti
  `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`; su 429
  anche `Retry-After` intero `>= 1`. Corpo 429 limiter:
  `{"error":"Rate limit exceeded: ...","detail":"Rate limit exceeded: ..."}`.
  Il 429 non e' un logout: il token resta valido.
- `POST /api/v1/auth/login` usa `@limiter.limit("10/minute")` per IP e, dentro
  l'endpoint, un throttle per email (10 fallimenti in 15 minuti). Sul 429 del
  limiter IP valgono corpo `{error, detail}` e header del limiter. Sul 429 del
  throttle per-account il corpo e' `{"detail":"Too many failed attempts, try later"}`;
  gli header del middleware possono essere presenti ma il `Retry-After` deriva
  dalla finestra del limiter IP, non dai 15 minuti del blocco account. La UI
  deve tollerare entrambe le forme di corpo e non assumere `error` sempre
  presente.
- L'immagine Brain in esecuzione sullo stack attivo `http://127.0.0.1:13000`
  puo' essere precedente a questa modifica (limite 30/min e senza header). Lo
  stack attivo non e' stato toccato; il contratto del branch e' 300/min con
  header. La UI deve funzionare in entrambi i casi: trattare il 429 come
  transitorio, mostrare attesa/retry e non cancellare la sessione.

La richiesta #10 e' coperta per Telegram sul branch (forma additiva e audit);
`/auth/me` ha header/budget gia' implementati. Per `/auth/login` la forma del
429 dipende dal throttle che scatta. La consegna Telegram reale resta
`BLOCKED` senza token/chat autorizzati.

### 3.11 Paginazione

- `GET /api/v1/telemetry/alerts`: `skip` (>=0), `limit` (1..1000, default 200),
  `severity`, `is_resolved` (alias `resolved`). Ordina per
  `Alert.timestamp desc`; restituisce array semplice. Nessun `total`,
  `has_more`, `offset` o envelope.
- `GET /api/v1/syslog/events` (alias `/api/v1/syslog`): `skip` (0..10000),
  `limit` (1..1000, default 200), `hostname`, `severity`; ordina per
  `timestamp desc`; array semplice, nessun total.
- `GET /api/v1/audit/logs` (alias `/api/v1/audit`): `skip` (>=0), `limit`
  (1..1000, default 100), `action` (uguaglianza esatta), `resource`
  (ILIKE), `username` (ILIKE), `exclude_test`/`include_test`; ordina per
  `created_at desc`; array semplice, nessun total. Non c'e' filtro `resource_id`.
- `GET /api/v1/timeline`: `hours` (1..720), `limit` (1..500, default 200),
  `sources` (CSV tra `siem,deception,alert,incident,telemetry`). Restituisce
  envelope `{window_hours, window_start, window_end, generated_at, sources,
  selected_sources, counts, items}`; `counts` e' calcolato sugli elementi
  raccolti, non e' un total globale della sorgente. Nessun `offset`/`page`.

La richiesta #11 e' **parzialmente coperta**: `skip`/`limit` esistono dove la
UI li usa gia'; `total`/`has_more` e `offset` timeline non esistono e restano
`contract pending`. Nota: l'ordinamento usa solo il timestamp (senza
tie-breaker id), quindi pagine successive con timestamp identici possono
essere instabili; e' un limite noto, non una garanzia di storicizzazione
stabile.

### 3.12 Seed agente stale/offline

Non esiste alcun endpoint fixture/seed o comando Brain autorizzato per creare
un agente con `last_seen` invecchiato. Il seed SQL manuale di Ember e' stato
fatto su un DB disposable/autorizzato e va tenuto esclusivamente in quel
perimetro. Un endpoint di seed test-only richiederebbe design di sicurezza
(gate esplicito non-prod, autorizzazione admin, audit, nessun effetto su stack
condivisi) e accordo Brain/QA; non e' implementato ne' approvato. La richiesta
#13 resta **non implementata / BLOCKED**.

## 4. Cosa puo' fare Ember subito senza nuova API Brain

1. Consumare il **contratto reale** disposition §2.1: `PATCH
   /api/v1/telemetry/alerts/{id}/disposition`, campi piatti, `reason`,
   `expected_revision`, gestione `409` con `current_revision`, `403/404/422`;
   mostrare lo storico letto da `/api/v1/audit/logs` filtrando `resource_id`
   lato client. Non usare la forma annidata ne' `POST /alerts/{id}/disposition`.
2. Usare `GET /api/v1/telemetry/agents` (non `/api/v1/agents`); mostrare
   `status`, `last_seen`, `last_event_at`, `last_event_type`, `capabilities`,
   `site`, `revoked`; `null` significa sconosciuto/non osservato, non healthy.
3. Su alert usare `evidence`, `disposition`, `remediations[]` (solo dettaglio),
   `rule_id`/`confidence` (solo dettaglio), `threat_reports[]` (solo dettaglio)
   e `telemetry` (solo dettaglio). Non dedurre campi mancanti da `len`, testo o
   timestamp.
4. Per remediation: usare `verified`, `attested`, `resolution_satisfied` e
   `verification_basis`. Solo `verified=true` e' verifica tecnica
   indipendente (non ancora prodotta); `attested=true` e'
   l'attestazione umana con evidenza (`resolver` consentito ma badge distinto,
   mai verde "verified"); in tutti gli altri stati mostrare non soddisfatto/
   bloccante. Non mostrare successo dopo `ack_ok`, `queued`, `completed`,
   `failed`, `timeout`, `rolled_back`, `offline` o `error`. Il `resolve` puo'
   rispondere `409` con i blocker.
5. Per SentinelX: leggere `rules.providers` booleani, `verdicts.items[].evidence.verdict.*`,
   `proposals.items`; per OSINT leggere `data.sources` (mappa) e
   `data.provider_status`, e mostrare `missing`/errore come non pulito.
   Nessun auto-apply delle proposte.
6. Per policy: mostrare `state`, `approved_by`, `approved_at`, `applied_at`,
   `last_error`, `pending_target_state`, e l'esito da
   `/rules/{id}/devices`; marcare `rolled_back_at`, `device_verification`,
   `audit_id` come pending.
7. Per Telegram: gestire `200 {status:"sent", detail}`, `502 {detail}`, `403`,
   `429`; nessun token in UI; non aspettarsi la struttura proposta finche' non
   sara' approvata.
8. Per liste: usare `skip`/`limit` gia' esistenti e indicare "API has no total";
   non inventare `has_more`/`offset` ne' pagine timeline.
9. Per sessione: trattare 429 come transitorio, rispettare `Retry-After` e
   `X-RateLimit-*` quando presenti, gestire l'assenza degli header sulla
   vecchia immagine, non fare logout ne' chiamare automaticamente
   `/auth/remember` su 429.

## 5. Coordinamento telemetria 25/50 — stato: proposta, non approvata

La proposta sensori e' in `docs/benchmarks/5.0/sensor-inventory.md` §12.5
(branch `feat/sensors`, commit `c2bd1cf`; test di contratto skip in
`54cbfd2`). Stato dichiarato: **proposed, not implemented**. Brain non l'ha
approvata e non l'ha implementata:

- `EventSchema` (`aegis-brain/app/api/schemas/common.py`) non contiene i quattro
  campi; il comportamento Pydantic di default ignora i campi extra, quindi un
  agente che li inviasse oggi verrebbe accettato ma i valori non sarebbero
  visibili a Brain.
- Il modello `Telemetry` (`aegis-brain/app/database/models.py`) non ha le
  quattro colonne.
- `process_telemetry` e `process_system_metrics_batch`
  (`aegis-brain/app/services/telemetry_service.py`) non li copiano.
- `GET /api/v1/telemetry/recent` (full e `slim`) non li espone.
- Nessun contratto condiviso C5 o C1 e' stato modificato per questi campi.

Semantica proposta da sensori, da confermare esplicitamente da WS-S, WS-U e
WS-A prima di qualsiasi implementazione:

| Campo | Tipo | Presenza/semantica proposta |
|---|---|---|
| `processes_total` | intero >= 0 | top-level `METRICS_REPORT`, presente con `processes` solo se l'enumerazione processi e' riuscita; numero di record validi prima del taglio a 25, non PID OS; `len(processes) == min(processes_total, 25)`. |
| `processes_truncated` | bool | presente con `processes_total`; `true` iff `processes_total > 25`, `false` anche a esattamente 25. |
| `flows_total` | intero >= 0 | top-level `METRICS_REPORT`, presente con `network_flows` solo se l'enumerazione flussi e' riuscita; conta connessioni `ESTABLISHED` con remote IP non vuoto, una per record; non e' `active_connections`; `len(network_flows) == min(flows_total, 50)`. |
| `flows_truncated` | bool | presente con `flows_total`; `true` iff `flows_total > 50`, `false` anche a esattamente 50. |

Coppie nulla/assenti: una coppia va omessa quando la lista corrispondente e'
omessa o l'enumerazione e' fallita; non inviare `0`/`false` per un risultato
sconosciuto. Lista vuota con enumerazione riuscita: `total: 0`,
`truncated: false` e lista vuota. I cap 25/50 e l'ordine della lista non
cambiano; `active_connections` resta invariato. Un Brain/agente vecchio senza
campi va mostrato come `unknown`, non come completo.

Coordinamento richiesto:

- **WS-S (sensori)**: confermare nomi, posizione top-level, presenza solo a
  coppia, definizione "record validi prima del cap", filtro flussi
  `ESTABLISHED` + remote IP e percorso di fallback Linux.
- **WS-U (Ember/frontend)**: confermare che la UI legga i campi e non
  `len(processes)`/`len(network_flows)`; `truncated=true` -> es. "25 di 26",
  `truncated=false` -> conteggio completo, campo assente/null -> `unknown`;
  non etichettare 25/50 esatti come troncati senza il booleano.
- **WS-A (Brain)**: dopo l'accordo e l'eventuale modifica C5 da parte
  dell'owner del contratto, aggiornare `EventSchema` con quattro campi
  opzionali/nullable, aggiungere quattro colonne nullable a `Telemetry` con
  migrazione additiva e reversibile, copiare i valori in entrambi i percorsi
  (`process_telemetry` e `process_system_metrics_batch`, incluso il caso di
  lista vuota), esporli in `/telemetry/recent` full e slim, mantenere `None`
  per righe legacy e consumer Redis. Rollout: Brain schema/migrazione/API ->
  agente -> UI; rollback agente rimuove i campi e lascia colonne nullable.
  Nessun campo obbligatorio nuovo, nessun cambio a C2/event schema v2.

Fino ad accordo esplicito dei tre owner: **nessuno dei quattro campi e'
approvato o implementato**; Ember deve lasciare lo stato `unknown/contract
pending` e non introdurre dipendenze UI dalla forma proposta. La presente
risposta non modifica [`docs/API_CONTRACTS_5.0.md`](../../API_CONTRACTS_5.0.md).

## 6. Gate aperti e limiti dichiarati

Restano aperti e non vengono chiusi da questa risposta:

- **Corpus operativo anti-FP**: manca corpus etichettato/autorizzato; i dati lab
  non sono un claim di produzione; il test esterno reale ha recall 0.0705
  (< 0.95) e non supera il gate.
- **OSINT live**: nessuna credenziale/quota autorizzata; verifiche solo con stub
  e test; provider reali non esercitati.
- **Remediation reale e multi-worker**: apply/rollback/verifica su host reali e
  scenario multi-worker non provati.
- **Scala/soak**: il test SIEM della fase 3 ha coperto 3.000 eventi su host
  locale disposable, non il target 5.000/s; soak di 7 giorni non chiuso.
- **Test skipped**: 8 skip noti (4 `yara-python`, 4 `dnsmasq`).
- **Playbook high/critical**: decisione di prodotto presa da Cristian
  (livelli di autonomia per regola/azione, default raccomandato, auto opt-in
  solo per azioni circoscritte e reversibili, approvazione per azioni ad alto
  impatto, alert risolto solo dopo verifica). Il gate Brain e' implementato e
  testato; dettagli e proposta API additiva per Ember in
  `docs/benchmarks/5.0/brain-autonomy-approval-gate.md`. Resta fuori perimetro
  l'esecuzione reale su host (apply/rollback/verifica multi-worker).
- **GA**: non dichiarata e non dichiarabile con i gate sopra aperti.

Cosa e' stato verificato in questa fase: solo coerenza tra richieste Ember,
contratto scritto, codice reale e test esistenti; nessuna verifica live nuova e
nessuna modifica al comportamento runtime.


## 7. Handoff Brain 2026-12-27 — profilo autorizzato, verifica remediation e spiegazioni

Questa sezione e' il contratto operativo per la sessione Frontend/Ember
sulle parti Brain stabilizzate il 2026-12-27. Non modifica
`docs/API_CONTRACTS_5.0.md` ne' `docs/PLAN_5.0/CONTRACTS.md`; nessuna UI e'
stata modificata da Brain. I campi marcati additivi sono retrocompatibili e
non richiedono migrazioni.

### 7.1 Profilo di detection autorizzato (lettura e amministrazione)

Lettura effettiva: `GET /api/v1/telemetry/agents` include in ogni
`AgentResponse` il campo additivo `detection_profile` (default
`{"profile": "standard", "authorized_by": null, "user_id": null,
"reason": "", "updated_at": null}`). E' leggibile da qualsiasi utente
autenticato con lo stesso `get_current_user` della lista agenti
(401 senza autenticazione; nessun nuovo permesso), con i filtri e la
paginazione esistenti invariati. La fonte e' esclusivamente
`Agent.meta["detection_profile"]`: metadati mancanti o malformati
falliscono chiusi su `standard`; `user_id` deve essere un intero non
booleano, `reason` una stringa (max 500), `updated_at` un ISO valido,
altrimenti il campo opzionale viene sanitizzato in `null`/stringa vuota
senza errore 500. La GET e' read-only: non modifica `Agent.meta` e non
scrive audit. Il marker `capabilities.detection_profile` inviato
dall'agente non e' autorizzazione e viene scartato dal backend.

Esempio agente `dev` autorizzato:

```json
{
  "agent_id": "...",
  "hostname": "ws-dev-01",
  "detection_profile": {
    "profile": "dev",
    "authorized_by": "admin",
    "user_id": 1,
    "reason": "workstation di sviluppo approvata",
    "updated_at": "2026-12-27T10:00:00+00:00"
  }
}
```

Amministrazione (permesso `manage`, ruolo admin):

- `PUT /api/v1/telemetry/agents/{agent_id}/detection-profile`
  body `{"profile": "standard" | "dev", "reason": "..."}` (`reason`
  opzionale, max 500; profilo fuori closed-set -> 422).
- `DELETE /api/v1/telemetry/agents/{agent_id}/detection-profile?reason=...`
  riporta l'agente a `standard`.

Risposta 200 delle mutazioni (invariata): `agent_id`, `profile`,
`authorized_by`, `user_id`, `reason`, `updated_at`, `previous_profile`.
Non serve un endpoint `GET` dedicato: la UI usa `detection_profile` dalla
lista agenti; non deve derivare lo stato dall'audit. Errori delle
mutazioni: 403 per non admin (con audit
`detection_profile_change_denied`), 400 `agent_id` non valido, 404
agente assente, 422 body non valido.

Audit: `detection_profile_changed` (campi `from`, `to`, `source="admin_api"`,
`reason`, utente) per ogni transizione autorizzata. Compatibilita':
campo additivo C1 con default sicuro, nessuna migrazione e nessuna
modifica ai contratti condivisi; i client esistenti ignorano il campo,
i consumer che lo leggono devono accettare `null`/vuoto e non trattare
`standard` come assenza di agente. Rollback: revert del commit; il campo
scompare senza dati da ripristinare. Verifica: test unitari
`test_dev_workload_profile.py` e integrazione
`test_detection_profile_auth.py` (lettura admin/user, 401 senza auth,
nessuna mutazione meta/audit, reset a `standard`, fail-closed, marker
client ignorato, campi legacy preservati).

### 7.2 Attestazione umana, verifica tecnica e resolve

**Semantica da mostrare in UI.** `verified` e' riservato a una verifica
tecnica indipendente dello stato sul dispositivo e oggi **non e' prodotto da
alcun endpoint pubblico**: il valore resta possibile solo da stato gia'
persistito/futuro meccanismo approvato. `POST .../{id}/verify` registra
invece una **attestazione umana** `operator_attested` con evidenza
obbligatoria legata a target/remediation e fresca. Entrambi sbloccano il
resolve (`resolution_satisfied=true`), ma non vanno presentati come la stessa
cosa: badge verde "verificato tecnicamente" solo con `verified===true`;
badge distinto "attestato dall'operatore" con `attested===true`; gli altri
stati sono non soddisfatti e bloccano il resolve.

Endpoint: `POST /api/v1/telemetry/remediations/{id}/verify` — permesso
`triage` (analyst/admin; viewer/responder -> 403). Nessuna migrazione.

Body (campi reali):

```json
{
  "outcome": "attested",
  "reason": "Endpoints checks after kill confirmed process absent",
  "evidence": {
    "target": "4242",
    "observed_state": "process_absent",
    "method": "endpoint EDR query + operator screen check",
    "observed_at": "2026-12-27T18:30:00+00:00",
    "agent_id": "00000000-0000-0000-0000-000000000000",
    "alert_id": 42,
    "remediation_id": 7
  }
}
```

- `outcome`: `attested | operator_attested | verified | failed` (default
  `attested`). `verified` e' accettato come alias legacy della richiesta ma
  viene salvato come `operator_attested`; la risposta non contiene mai
  `status="verified"` per questo endpoint. Valore fuori insieme -> 422.
- `reason`: obbligatorio, 3..500 caratteri, redatto/sanitizzato.
- `evidence`: per l'attestazione di successo e' obbligatorio; per `failed` e'
  opzionale. Deve essere un oggetto JSON sanificato, massimo 8192 byte UTF-8
  (oltre -> 400). Campi obbligatori per il successo: `target` (stringa non
  vuota; match case-insensitive con `RemediationAction.target`), `observed_state`,
  `method`, `observed_at` (ISO-8601 con timezone). Binding opzionali ma
  verificati se presenti: `agent_id`, `alert_id`, `remediation_id`.
- Freschezza: `observed_at` massimo 900 s nel passato, massimo 120 s nel
  futuro, e non precedente a `executed_at - 120 s` (se `executed_at` esiste).

Risposta 200 (campi reali; esempio non sensibile):

```json
{
  "id": 7,
  "alert_id": 42,
  "action": "kill_process",
  "target": "4242",
  "status": "operator_attested",
  "verified": false,
  "attested": true,
  "resolution_satisfied": true,
  "verification_basis": "operator_attestation",
  "executed_at": "2026-12-27T18:20:00+00:00",
  "details": "...[outcome=operator_attested by=analyst at=... basis=operator_attestation evidence_sha256=...]",
  "verification": {
    "remediation_id": 7,
    "alert_id": 42,
    "outcome": "operator_attested",
    "status": "operator_attested",
    "previous_status": "ack_ok",
    "verification_basis": "operator_attestation",
    "agent_status": "online",
    "reason": "Endpoints checks after kill confirmed process absent",
    "actor": {"id": 3, "username": "analyst-demo", "role": "analyst"},
    "evidence": {"target": "4242", "observed_state": "process_absent", "method": "endpoint EDR query + operator screen check", "observed_at": "2026-12-27T18:30:00+00:00"},
    "evidence_sha256": "0123456789abcdef",
    "decided_at": "2026-12-27T18:30:05+00:00",
    "changed": true,
    "idempotent": false
  },
  "idempotent": false
}
```

Un replay identico (stesso attore + stessa evidenza, cioe' stesso hash) su una
remediation gia' `operator_attested` o `failed` risponde 200 con
`idempotent: true` e `changed: false`, senza creare un nuovo audit; in questo
caso `verification` contiene solo il sottoinsieme
`remediation_id, alert_id, outcome, status, verification_basis, agent_status,
changed, idempotent` (non `reason/actor/evidence/previous_status/decided_at`).

**Precondizioni e transizioni.** `/verify` su successo richiede un ACK
positivo di esecuzione (`ack_ok` o legacy `ok`/`success`, ottenuto da ACK
agente o webhook 2xx) e che l'agente target sia `online` alla richiesta; un
agente `offline`/`stale`/`unknown` -> 409 con audit rifiuto.
`queued`, `pending_approval`, `rejected`, `unsupported`, `completed`,
`executed` non sono attestabili. `failed` e' accettato dopo un ACK di
esecuzione (`ack_ok` e stati di esito `failed/timeout/offline/error/denied`).
`operator_attested`, `verified` e `failed` sono terminali: un replay diverso
(attore o evidenza diversi), un downgrade a `failed`, o un nuovo tentativo su
`verified` tecnico -> 409 con audit `remediation_outcome_verify_refused`.
Un ACK tardivo dell'agente non sovrascrive `operator_attested`, `verified`,
`failed` o `rolled_back`; puo' aggiornare `timeout`/`offline` a `ack_ok` (solo
esecuzione registrata, il resolve resta bloccato finche' non arriva
un'attestazione valida).

**Errori.** `400` motivo/evidenza non validi (assente, tipo errato, target non
corrispondente, binding errato, `observed_at` malformato/stale/futuro, >8192
byte; include evidenza obbligatoria mancante); `403` ruolo senza `triage`;
`404` remediation assente; `409` stato non attestabile/terminale, replay con
attore o evidenza diversi, target non online, `verified` tecnico non
sovrascrivibile; `422` body Pydantic non valido. Su 400/409 l'audit di rifiuto
e' committato. Il resolve con blocker risponde `409` con dettaglio
`Cannot resolve alert with unverified remediation: ...` e audit
`resolve_alert` con `outcome=refused_unverified_remediation`.

**Audit.** Azioni reali: `remediation_outcome_attested`,
`remediation_outcome_failed`, `remediation_outcome_verify_refused`, oltre a
`remediation_ack` (ACK agente) e `resolve_alert`. I dettagli includono attore
(`id`, `username`, `role`), `remediation_id`, `alert_id`, `agent_id`,
`action`, `target`, `previous_status`, `status`, `outcome`,
`verification_basis`, `evidence_target`, `agent_status`, `reason`, evidenza
sanificata, `evidence_sha256`, `decided_at`; i rifiuti aggiungono `code`.
`details` della remediation contiene il marker
`[outcome=... by=... at=... reason=... basis=... evidence_sha256=...]`.

**Campi presenti negli oggetti remediation** (`GET /api/v1/telemetry/alerts/{id}`
sezione `remediations[]`, `GET /api/v1/telemetry/remediations`, risposta di
approvazione/verifica; anche in `remediation_evidence` dell'audit
`resolve_alert`): `id, alert_id` (solo lista/verify; assente nel dettaglio
alert), `action, target, status, verified, attested, resolution_satisfied,
verification_basis, executed_at, details`. `verified` e' `status=="verified"`,
`attested` e' `status=="operator_attested"`, `resolution_satisfied` e'
vero per entrambi, `verification_basis` e' `independent_technical` /
`operator_attestation` / `null`. `verified` non e' prodotto dall'endpoint
`/verify`; non esiste ancora un campo/endpoint per la verifica tecnica
automatica: se la UI vuole un badge o un flusso tecnico serve una proposta
additiva approvata prima di implementarla. Nessun campo `proposal_id`,
`state`, `outcome` enumerato, `outcome_evidence_ref`, `actor`,
`updated_at`, `audit_id` esiste dentro l'oggetto remediation.

### 7.3 Spiegazioni alert, confidenza e indicatori OSINT

- `GET /api/v1/telemetry/alerts/{alert_id}` espone gia' `severity`,
  `confidence`, `evidence.explanation` (`facts`, `inferences`, `unknowns`,
  `severity{level,rationale}`, `confidence{level,rationale}`,
  `contributors`) e `disposition`.
- `confidence` nel dettaglio ora ha fallback da regola -> evidenza ->
  `explanation.confidence.level`; per alert non statici puo' quindi essere
  valorizzata anche senza `rules`. Mostrare severita' e confidenza come
  campi distinti e separare fatti, inferenze e ignoti; `event.quality`,
  `event.sampling`, `event.drop_reason` e `event.provenance` sono fatti
  osservati quando presenti (non inventare valori mancanti).
- Profilo dev autorizzato: `evidence.detection_profile="dev"` e
  `profile_adjustment` descrivono l'abbassamento context-sensitive; mostrare
  `original_severity` e la motivazione, senza nascondere l'alert.
- SentinelX/OSINT: usare solo i campi di provenance/freshness/coverage/
  degraded/conflicts documentati in `docs/SENTINELX_OSINT.md`; un provider
  mancante/down/rate-limited/stale/malformato produce `unknown`/degradato,
  mai un verdetto verde rassicurante.

### 7.4 Perimetro e cose non promesse

Brain non ha modificato frontend, Network/sensori, Kraken, schema condiviso
o migrazioni. Non esiste ancora un `GET` dedicato per il profilo di
detection ne' un elenco UI delle verifiche remediation (l'audit e' leggibile
da `/api/v1/audit/logs` filtrando `resource_id`); non esiste un campo o
endpoint per la verifica tecnica indipendente che produca `verified`. Se
Frontend li ritiene indispensabili, va aperta una proposta additiva con
consumer, rollout e rollback prima di implementarli. Non verificato live:
UI/browser, host reali di remediation, provider OSINT/Telegram reali.
