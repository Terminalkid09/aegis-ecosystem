# Brain: gate di autonomia e approvazione per azioni playbook/remediation

Data: 2026-12-25
Branch: `feat/brain`, base `fe55718`
Ambito: decisione di prodotto presa da Cristian; implementazione Brain-side
minima, additiva e fail-closed. Nessuna esecuzione su host reali, nessuna
modifica a frontend, sensori, Kraken o stack attivo `127.0.0.1:13000`.

## 1. Decisione di prodotto recepita

- Livelli di autonomia per regola/azione.
- Comportamento raccomandato di default: nessuna esecuzione automatica.
- Auto-esecuzione solo con opt-in esplicito e solo per azioni circoscritte e
  reversibili.
- Approvazione esplicita e auditabile obbligatoria per azioni ad alto impatto.
- Alert risolto solo dopo verifica dell'esito della remediation.

Questa decisione sostituisce il precedente punto aperto "decisione sul gate
playbook high/critical". Il gate e' ora implementato lato Brain; non e' piu'
una decisione in attesa di Cristian.

## 2. Esito dell'esame del codice esistente

- **Playbook** (`app/services/playbook_engine.py`, `app/api/v1/playbooks.py`):
  prima del fix, `check_and_execute_playbooks` eseguiva tutte le azioni di un
  playbook attivo senza usare `ACTION_RISK`. Quindi `kill_process`,
  `isolate_host`, `eradicate`, `remove_persistence` (high/critical) potevano
  partire senza approvazione. Esistevano solo metadati di rischio e dry-run.
- **Auto-remediation da regola** (`app/services/redis_consumer.py`,
  `CustomRule.auto_remediation`): prima del fix, `kill_process` veniva
  accodato automaticamente appena la regola lo richiedeva, senza approvazione,
  pur essendo `high` e `reversible=false`.
- **Policy firewall/DNS** (`app/services/policy/service.py`,
  `app/api/v1/policy.py`): gia' coperta. Una regola nasce `proposed`; `apply`
  richiede lo stato `approved` (altrimenti 409) e l'approvazione e' un'azione
  esplicita `analyst`/`admin` con transizione e audit. Il percorso SentinelX
  produce solo bozze draft e non applica nulla in automatico.
- **Resolve alert** (`app/services/alert_lifecycle.py`): gia' bloccato con 409
  se esiste una remediation non verificata (`queued`, `failed`, `timeout`,
  `rollback`, ...). Solo `ok|success|verified` sblocca. Nessuna modifica
  necessaria.

## 3. Implementazione Brain

### 3.1 Classificazione per azione

`evaluate_action_autonomy(action_type, autonomy)` in
`app/services/playbook_engine.py`:

- `autonomy="recommended"` (default) -> `decision="require_approval"`,
  `reason="default_recommended"`.
- `autonomy="auto"` -> `decision="allow_auto"` solo se l'azione e' nel
  catalogo `ACTION_RISK`, ha `risk` in `low|medium` e `reversible=true`.
- `autonomy="auto"` su azione high/critical o non reversibile ->
  `decision="require_approval"`, `reason="action_not_auto_eligible"` (fail-closed).
- Azione sconosciuta -> `risk="critical"`, `approver="admin"`,
  `reversible=false`, mai auto.
- Valore `autonomy` non valido -> normalizzato a `recommended` (fail-closed).

Azioni attualmente auto-ammesse con opt-in esplicito: `webhook`, `verify`,
`collect_ioc`, `deisolate_host`, `release_host`, `quarantine_binary`,
`dns_sinkhole`, `block_ip_temporal`, `update_agent`.
Azioni che richiedono sempre approvazione: `kill_process`, `kill_process_tree`,
`remove_persistence`, `block_ip`, `isolate_host`, `eradicate` e ogni azione
sconosciuta.

### 3.2 Playbook

- Nuova colonna `playbook_actions.autonomy` (`String(20)`, default e
  server_default `recommended`, `nullable=false`) con migrazione additiva
  reversibile `alembic/versions/0034_playbook_action_autonomy.py`.
- `create_playbook` accetta `actions[].autonomy` (`recommended` di default).
  Se `autonomy="auto"` su un'azione non auto-ammessa risponde `422`; le azioni
  esistenti e i client che non inviano il campo restano `recommended`.
  Non esiste ancora un endpoint per modificare le azioni di un playbook
  esistente: l'opt-in si imposta alla creazione (o con una modifica dati
  autorizzata).
- `check_and_execute_playbooks`:
  - se tutte le azioni sono `allow_auto`, esegue una sola volta (idempotenza
    Redis esistente) e registra `playbook_action_result` con decisione
    `auto_opt_in`;
  - se almeno un'azione richiede approvazione, non esegue nulla: crea
    `PlaybookExecution.status="pending_approval"` con
    `result.approval={decision:"pending", required_approver, requested_by,
    requested_at}` e `result.actions` (metadati di rischio, autonomia,
    decisione), e registra l'audit `playbook_approval` (`event=requested`).
    Il blocco dell'intera sequenza evita di eseguire fuori ordine azioni che
    dipendono da una azione ad alto impatto non ancora approvata.
- `decide_playbook_execution`: approva/rifiuta una richiesta
  `pending_approval`. Attore autorizzato: `analyst` o `admin` per azioni con
  `approver="analyst"`; solo `admin` se almeno un'azione richiede
  `approver="admin"`. `viewer`/`user`/`auditor`/`responder` -> 403.
  Approvazione e rifiuto sono idempotenti; una decisione opposta su uno stato
  gia' deciso -> 409. L'approvazione registra `playbook_approval`
  (`event=decided`, attore, ruolo, motivo, istante), esegue le azioni e
  registra `playbook_action_result` con decisione `approved`, attore, stato e
  risultati. Non viene usato `status="completed"` per indicare un esito
  verificato di remediation.
- Nessuna auto-esecuzione di default: un playbook attivo con azioni
  high/critical o senza opt-in esplicito crea ora una richiesta
  `pending_approval`, non accoda comandi.

### 3.3 Auto-remediation da regola

- `_execute_auto_remediation` valuta `evaluate_action_autonomy(action, "auto")`;
  l'opt-in della regola (`CustomRule.auto_remediation`) non e' sufficiente per
  un'azione high/non reversibile. `kill_process` viene registrato come
  `RemediationAction.status="pending_approval"` con
  `details="Approval required: ...; no command sent"` e audit
  `auto_remediation` con `decision="pending_approval"`, `risk`, `reversible`,
  `approver`, `reason`. Nessun comando viene accodato.
- `decide_rule_auto_remediation`: solo `analyst`/`admin` (o `admin` per azione
  sconosciuta) decide; approvazione accoda `KILL_PROCESS` con `delivery_id`,
  binding ACK e audit `auto_remediation_approval` (attore, decisione, motivo,
  stato risultato, delivery id). Rifiuto -> `status="rejected"`, nessun
  comando, audit. Entrambe sono idempotenti. `queued` resta non verificato e
  non chiude l'alert; `failed` resta bloccante.
- Le azioni non supportate restano `unsupported` senza invio comandi.

## 4. Proposta API additiva recepita nel contratto

`docs/API_CONTRACTS_5.0.md` §3.3 e' ora allineato a questo documento
(modifica solo documentale, nessun cambiamento di comportamento API). Le
seguenti aggiunte restano retrocompatibili per l'integrazione Ember:

### 4.1 Endpoint e payload

1. `POST /api/v1/soar/playbook-executions/{execution_id}/approval`
   - Auth: `analyst` o `admin` (per azioni con `approver="admin"`: solo admin).
   - Body: `{"decision":"approved"|"rejected","reason":"..."}` (`reason`
     opzionale, max 500).
   - Errori: `403` ruolo non autorizzato; `404` execution assente; `409` stato
     non `pending_approval`/decisione opposta; `422` decisione non valida.
   - `200`: oggetto execution con `id, playbook_id, alert_id, triggered_by,
     status, approval, result, started_at, completed_at`.
     - `status`: `pending_approval` -> `rejected` oppure `running` ->
       `completed|failed`; `dry_run` resta invariato.
     - `approval`: `decision` (`pending|approved|rejected`), `required_approver`,
       `requested_by`, `requested_at`, `actor` (`id, username, role`),
       `decided_at`, `reason`.
   - Idempotenza: stessa decisione ripetuta -> `200` senza nuova esecuzione,
     comando o audit; decisione opposta dopo una decisione -> `409`.
2. `POST /api/v1/telemetry/remediations/{remediation_id}/approval`
   - Stessa auth/body/errori; `200` restituisce la remediation
     (`id, alert_id, action, target, status, executed_at, details`).
   - `status` nuovi: `pending_approval`, `rejected`; dopo approvazione
     `queued` o `failed`. Solo un ACK agente verificato porta a
     `ok|success|verified`.
3. Campi additivi in risposte esistenti:
   - `GET /api/v1/soar/playbooks`: ogni azione include `autonomy, risk,
     reversible, approver, auto_eligible`.
   - `GET /api/v1/soar/playbook-executions`: ogni elemento include
     `triggered_by` e `approval`.
   - `POST /api/v1/soar/playbooks`: `actions[].autonomy` opzionale, default
     `recommended`.

### 4.2 Audit per lo storico

- `playbook_approval`: `resource="playbook_execution"`,
  `resource_id=<execution_id>`; `details.event` = `requested` o `decided`,
  `decision`, `actor`, `reason`, `playbook_id`, `alert_id`, `actions[]`.
- `playbook_action_result`: `resource="playbook_execution"`, `details` con
  `execution_id`, `decision` (`auto_opt_in|approved`), `actor`, `status`,
  `results[]{action_type,target,risk,reversible,status,command,delivery_id}`.
- `auto_remediation` (esistente): per richieste da regola include
  `decision="pending_approval"`, `risk`, `reversible`, `approver`, `reason`.
- `auto_remediation_approval`: `resource="alert"`, `resource_id=<alert_id>`,
  `details` con `decision`, `actor`, `reason`, `remediation_id`, `action`,
  `target`, `result_status`, `delivery_id`.
- Filtro API: `GET /api/v1/audit/logs?action=playbook_approval` (o
  `playbook_action_result`, `auto_remediation_approval`); il filtro per
  `resource_id` resta lato client perche' l'endpoint audit non lo supporta.

### 4.3 Comportamento UI proposto

- Mostrare `autonomy=recommended` come raccomandazione, non come esecuzione
  avvenuta; mostrare `pending_approval` con ruolo richiesto
  (`required_approver`) e pulsanti Approva/Rifiuta abilitati solo per
  `analyst`/`admin` (admin per `required_approver=admin`).
- Dopo l'approvazione, mostrare prima `queued` come "in attesa di esito
  verificato", mai come successo; l'alert resta non risolvibile finche' non
  esiste un ACK verificato. `failed`/`rejected` restano bloccanti e visibili.
- Per policy/SentinelX non cambia nulla: proposta draft -> approvazione
  esplicita -> apply; nessun auto-apply.

## 5. Test eseguiti in questa fase

Con `env -u AEGIS_ENROLL_TOKEN_FILE` e DB/Redis disposable dedicati
(`brain5-gate-pg` 127.0.0.1:25434, `brain5-gate-redis` 127.0.0.1:26381; non
toccato lo stack attivo):

- `tests/test_approval_gate.py` + `tests/test_playbook_idempotency.py` +
  `tests/test_incident_response.py`: `36 passed`.
- `tests/test_remediation_truth.py -k "eradicates or eradicate_all or webhook or auto_remediation"`:
  `7 passed`.
- `tests/integration/test_approval_gate_api.py`: `3 passed` (API approve/reject,
  RBAC, audit, idempotenza, 409 resolve con remediation non verificata, poi
  200 dopo ACK `ok`; API remediation approve/audit).
- Suite mirata esistente (`test_approval_gate.py`, `test_playbook_idempotency.py`,
  `test_remediation_truth.py`, `test_alert_resolve_truth.py`,
  `test_incident_response.py`, `test_security.py`,
  `integration/test_playbooks_script.py`, `integration/test_alert_disposition.py`,
  DB/Redis disposable): `76 passed, 21 warnings`.

Copertura esplicita: nessuna esecuzione senza approvazione (high/critical,
default recommended), auto solo con opt-in per low/medium reversibili,
approvazione attore autorizzato, attore non autorizzato 403, rifiuto/pending,
idempotenza, audit di richiesta/decisione/risultato, esito `queued` che non
chiude l'alert.

Non eseguiti in questa fase: remediation reale su host, deploy, test
distruttivi.

Dopo il fix di sicurezza ACK/idempotenza (vedi §7) e l'allineamento del
contratto:
- suite Brain completa (`pytest tests -q --no-cov -rs`, DB/Redis disposable,
  `REQUIRE_INTEGRATION=1`): **1194 passed, 8 skipped, 24 warnings** in
  139.47s. Gli 8 skip sono i 4 `yara-python` e i 4 `dnsmasq`; nessun FAIL.
- test mirati gate (`test_approval_gate.py`,
  `integration/test_approval_gate_api.py`, `test_alert_resolve_truth.py`,
  `test_remediation_truth.py`): **58 passed**.
- `alembic upgrade head` -> `downgrade 0033` -> `upgrade head` su DB
  disposable: `0034 (head)`.
- `ruff check` sui file Python modificati: `All checks passed!`.
- I 4 test yara erano passati in una venv isolata Python 3.13 con
  `yara-python 4.5.4` nella fase precedente; in questa suite restano SKIP
  perche' la venv principale 3.15 non ha il pacchetto. I 4 test dnsmasq
  restano SKIP: nessun binario disponibile e nessun servizio installato.

Verifica migrazione (DB disposable `aegis_mig`): `alembic upgrade head` fino a
`0034 (head)`, `downgrade 0033`, nuovo `upgrade head`: tutti riusciti.

Test yara-python/dnsmasq in questa fase:
- I 4 test yara saltati nella venv principale (`test_fim_yara.py` 3 test,
  `test_yara_feed.py::test_real_engine_compiles_feed_rules`) sono stati
  eseguiti in un ambiente Python 3.13 isolato `.tmp/yara-venv` con
  `yara-python 4.5.4`: **4 passed**. La venv principale 3.15 non ha
  `yara-python`, quindi nella suite normale restano SKIP finche' non viene
  aggiunto il pacchetto supportato.
- I 4 test dnsmasq restano **SKIP**: nessun binario `dnsmasq` in PATH o nelle
  directory non privilegiate Windows/Git Bash; non e' stato installato alcun
  servizio di sistema. Restano esplicitamente non verificati.

## 6. Gate e limiti residui

- Il gate high/critical e' **chiuso lato logica Brain e test**; restano fuori
  perimetro l'esecuzione reale su host, il multi-worker e l'apply/rollback
  verificato (gate operativo separato).
- `CustomRule.auto_remediation` continua ad accettare il valore legacy, ma
  per `kill_process` produce solo `pending_approval`; nessun comando parte
  senza approvazione.
- Non esiste un endpoint per modificare `actions[].autonomy` di un playbook
  esistente; e' necessario crearne uno nuovo o una modifica dati autorizzata.
- Restano aperti e non chiusi da questa sessione: corpus operativo anti-FP
  (serve corpus operatore autorizzato; il corpus esterno reale non supera il
  gate recall), OSINT live (servono credenziali/quota autorizzate), scala/soak
  (serve soak 7 giorni e ambiente dedicato), esecuzione reale/multi-worker
  (servono host/agenti reali e scenario multi-worker), 4 test dnsmasq
  (`dnsmasq` non installato e non installabile come servizio di sistema).
  GA non dichiarata.

## 7. Audit sicurezza dei percorsi di esecuzione (2026-12-25)

Verifica mirata di trigger automatici, chiamate manuali, retry/idempotenza,
approvazioni, azioni sconosciute/non reversibili, ruoli e ACK.

Percorsi verificati:
- Trigger automatici: solo `telemetry_service._finalize_created_alerts` e
  `siem_pipeline.run_playbooks_for_alerts` chiamano
  `check_and_execute_playbooks`; entrambi passano dal gate. Il dry-run e' solo
  manuale (`analyst`/`admin`) e non esegue azioni.
- Playbook: non esiste un endpoint di esecuzione manuale; create/update/dry-run
  richiedono `analyst`/`admin`; create rifiuta `auto` su azioni non eleggibili
  con `422`; le azioni esistenti restano `recommended`.
- Idempotenza/retry: chiave Redis `playbook:exec:<playbook>:<alert>` fail-closed
  se Redis non risponde; cooldown non amplia l'autonomia; decisioni ripetute
  sono idempotenti; decisione opposta -> `409`.
- Approvazioni: endpoint e servizio controllano il ruolo; azione sconosciuta
  richiede `admin`; il controllo ruolo ora precede anche il ritorno
  idempotente (prima un analyst che ripeteva una decisione admin-only poteva
  ricevere `200` senza cambiare stato).
- Auto-remediation regola: solo `kill_process` e' supportato e crea
  `pending_approval`; approvazione accoda solo dopo decisione `analyst`/`admin`;
  ruolo controllato prima dell'idempotenza anche qui; azione sconosciuta ->
  `unsupported` e mai auto.
- ACK: corretto un difetto reale. Il fallback per `alert_id` poteva
  selezionare una remediation `pending_approval`/`rejected` e marcare `ok`
  anche senza comando accodato, oppure una remediation di azione diversa dal
  comando. Ora il fallback seleziona solo righe con comando accodato, dello
  stesso tipo di comando; un comando sconosciuto non aggiorna nulla. Anche la
  mappa `delivery_id` non sovrascrive stati non eseguibili.
- Resolve/incidenti: `queued`, `pending_approval`, `rejected`, `failed`
  restano bloccanti; solo `ok|success|verified` sbloccano.
- Policy/SentinelX: gia' coperti (draft -> approvazione -> apply; nessun
  auto-apply).

Test di regressione aggiunti: ruolo richiesto su decisione playbook/regola
ripetuta; ACK che non verifica `pending_approval`/`rejected` via API e resolve
che resta `409`; selettore ACK che ignora stati non eseguibili e azioni
diverse.

Residuo fuori dal gate playbook/remediation: `POST /api/v1/telemetry/agents/{id}/isolate`
resta un controllo manuale diretto per `responder`/`analyst`/`admin`, con audit
`agent_isolate`, senza flusso di approvazione separato. Non e' stato cambiato
per non rompere il contratto UI in integrazione; se il prodotto vuole
approvazione anche per l'isolamento manuale serve un handoff Ember dedicato.
Nessun percorso playbook/remediation aggira il gate dopo questi fix.
