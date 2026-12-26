# Brain: detection quality, SentinelX/OSINT, SIEM pipeline e disposition alert

date: 2026-12-25
commit: working tree su `feat/brain`, base `532eda333aa5800a2814e0b395e6f74494ecaf3c` (nessun commit creato)
ambito: solo `aegis-brain/**` e documenti/raw assegnati; nessuna modifica a frontend, sensori/agent o Kraken
ambiente: Windows 11 dev host, Python 3.15.2; Postgres 16-alpine e Redis 7-alpine disposable avviati con nome rete/container `brainv5-verify-*` e rimossi a fine prova

## 1. Sintesi

Implementate e verificate le parti Brain assegnate della fase 2:

1. Gate di qualità per ridurre i falsi positivi evidenti di flow/UEBA e anomalie
   host-wide, senza sopprimere la telemetria grezza e senza creare suppression
   generiche.
2. SentinelX/OSINT con provenienza, freshness/TTL, copertura, conflitti,
   degradazione esplicita e gestione sicura degli errori: nessun verdetto
   `known` (clean) da provider mancante/down/stale. Documentazione:
   `docs/SENTINELX_OSINT.md`.
3. Affidabilità SIEM: timestamp RFC5424 NIL, limiti raw/messaggio, dedup
   in-batch e replay Redis, failure mode con store down, evidenze di
   provenienza negli alert, stato pipeline ispezionabile e drain/stop del
   listener con conteggio drop.
4. Disposition alert (`true_positive` / `false_positive` / `inconclusive`) via
   API, senza migrazioni, con audit append-only, revisione ottimistica,
   idempotenza, redazione evidenze e nessun effetto su resolve/regole/
   suppressioni.

## 2. Detection quality / falsi positivi

Modifiche:

- `aegis-brain/app/services/detection_quality.py` (nuovo): gate condivisi.
  - Esclude dal **rilevamento** flow loopback-only (`127.0.0.0/8`, `::1`,
    localhost), flow senza endpoint, zero byte/packet, flow chiuso senza
    contatori di payload, flow `flow_truncated`, eventi con qualità
    `degraded`/`partial`/`sampled` o `drop_reason`.
  - La telemetria grezza resta persistita da `/telemetry/report` e dal
    consumer Redis: il gate ferma solo la promozione ad alert.
- `aegis-brain/app/services/ueba.py`: applica i gate a eventi e baseline di
  rate; un'anomalia di login con identità degradata (senza `session_id`)
  scende a `LOW` con `quality` nell'evidenza; la baseline di rate conserva
  fino a 20 riferimenti agli eventi sorgente per la provenance.
- `aegis-brain/app/services/anomaly_engine.py`: rileva solo picchi verso
  l'alto (z-score direzionale, non `abs`) e rifiuta valori non finiti.
- `aegis-brain/app/services/telemetry_service.py`: un'anomalia di risorse
  host-wide senza processo attribuito non viene presentata come HIGH
  confermata; resta un'osservazione `LOW`, `confidence: low`,
  `corroborated: false`, `context: host-wide`. Restano visibili e le
  anomalie con processo attribuito mantengono la severity del motore.
- `aegis-brain/app/services/flow_detections.py`: applica il gate ai flussi,
  aggiunge provenance (`event_id`, `event_time`, `confidence`, `quality`,
  `loopback`, `flow_truncated`) alle evidenze.
- `aegis-brain/app/services/redis_consumer.py`: applica il gate ai rilevamenti
  live.
- `aegis-brain/app/rules/correlation/flow_port_sweep.yml` e `port_sweep.yml`:
  esclusione esplicita del sender loopback anche per log SIEM che non passano
  dall'adapter live.
- `aegis-brain/app/services/alert_policy.py` / `telemetry_service.py`:
  rimosso il muting triage di 7 giorni derivato dal resolve; resta solo il
  cooldown anti-storm di 1 h e l'allowlist lab esplicita. Il triage di un
  alert non spegne la stessa detection.

Test e regressioni:

- `aegis-brain/tests/test_false_positive_gates.py` (nuovo)
- `aegis-brain/tests/test_alert_policy.py` (aggiornato)
- `aegis-brain/tests/test_alert_resolve_truth.py` (nuovo, fase 1)

Limiti dichiarati (gate anti-FP del piano **non completamente superato**):

- Non è stato costruito un corpus operativo etichettato e autorizzato che
  copra tutte le famiglie di alert attive né misurata precision/recall/FP per
  regola/fonte/OS con intervalli; non è stata definita una soglia GA.
  Le correzioni si basano su fixture negative e casi candidati osservati
  (snapshot UI 2026-12-24), non su ground truth né su claim produttivo.
- Baseline e delta dei falsi positivi per regola/fonte/OS sono **non
  pubblicati**: richiedono il corpus e la metodologia di cui sopra.
- Lo stato UI dei sensori degraded / eventi persi / presentazione degli
  alert non è stato modificato né verificato (fuori perimetro).
- Mappatura MITRE, coverage per OS e catalogo di tutte le regole non sono
  stati rifatti organicamente in questa fase.

## 3. SentinelX / OSINT

Dettaglio in `docs/SENTINELX_OSINT.md`:

- Fonti: VirusTotal, AbuseIPDB e Shodan per IP; VirusTotal e DNS di contesto
  per dominio. Input validati; chiavi da env/override DB, mai esposte negli
  errori o log.
- Provenienza per provider e stato (`ok`/errore), origin
  (`cache`/`live`/`unavailable`), fetched_at, age, cache_hit, cached_until,
  ttl, stale; coverage e conflicts; degraded esplicito.
- TTL: 24 h per verdetti completi, 300 s per copertura parziale, 60 s per
  tutti i provider falliti; cache in `OSINTReport`.
- Verdetto: `known` solo con copertura completa/fresca di tutti i provider
  autorevoli; provider mancante/down/rate-limited/timeout/stale producono
  `unknown` salvo evidenza positiva.
- Errori HTTP mappati (`rate_limited`, `auth_error`, `not_found`,
  `provider_error`), timeout 10 s, un tentativo per provider, nessun retry
  automatico, cooldown Redis con fallback locale; errori sanitizzati.
- `IPReputation` non declassa un `malicious`/`suspicious` noto né sostituisce
  una riga `known` con dati parziali/degradati.

Test: `aegis-brain/tests/test_sentinelx_osint_provenance.py` (nuovo), test
esistenti `test_sentinelx.py` e `test_osint.py`; E2E verifica input non valido
(`400`) e viste verdict/rules. Non verificati: provider reali (nessuna
credenziale/quota autorizzata), UI SentinelX, qualità dei dati live e limiti
di quota reali.

## 4. Pipeline SIEM

Modifiche:

- `aegis-brain/app/ingest/parsers/syslog.py`: RFC5424 con NILVALUE timestamp
  usa `received_at` (con indicazione `timestamp_source=received_at`); raw
  limitato a 8192 caratteri e messaggio a 4000; normalizzazione NFC.
- `aegis-brain/app/services/siem_pipeline.py`: `received_at` valido anche se
  assente/None; conteggio troncature riportato; dedup in-batch; rilascio del
  claim Redis se lo store fallisce; evidenze Sigma/correlazione con
  provenance (`detector`, `rule_id`, `confidence`, `source`, `source_type`,
  `event_id`, `event_time`, ecc.).
- `aegis-brain/app/services/siem_store.py`: `release_event` per liberare il
  claim di dedup su errore store.
- `aegis-brain/app/services/syslog_server.py`: drain/stop con timeout 5 s,
  conteggio `dropped`, health UDP/TCP con `udp_error`/`tcp_error`,
  `batch_size`, `batch_window_s`; meta senza timestamp null.
- `aegis-brain/app/api/v1/ingest.py`: `GET /api/v1/ingest/pipeline` con stato
  listener, dedup, limiti; richiede autenticazione.

Test: `tests/test_siem_reliability.py` (nuovo), `tests/test_syslog_listener.py`,
`tests/integration/test_siem_ingest.py` (`TestQueryRelevantObservability`),
`tests/test_siem*.py` esistenti inclusi nella suite completa. E2E reale:
listener UDP+TCP, pipeline state, syslog RFC5424 NIL timestamp scrive
`syslog_events` e cerca l'evento, payload malformato `422`, ingest corpus
Windows produce alert Sigma con provenance.

Limiti: UDP resta best-effort (drop possibili sotto flood, conteggiati);
failure mode con Redis/store down coperti dai test ma non da un fault
injection di rete reale durante l'E2E; ingest lag/throughput a volume non
misurati in questa fase; retention non rieseguita in questa fase; fonti
SIEM promesse oltre syslog/Windows non riesaminate qui.

## 5. Disposition alert

- `app/services/alert_lifecycle.py`: vocabolario `true_positive`,
  `false_positive`, `inconclusive`; fonte di verità append-only in
  `AuditLog` (`action="alert_disposition"`, `resource="alert"`), revisioni
  incrementali, `expected_revision` per concorrenza ottimistica, replay
  identico dallo stesso attore idempotente, evidenza sanificata/redatta e
  limitata a 8192 byte.
- `app/api/v1/telemetry.py`: `GET/PATCH /api/v1/telemetry/alerts/{id}/disposition`
  con RBAC `triage`, validazione input (`422`), conflitto revisione (`409`);
  `disposition` additivo in lista e dettaglio alert.
- `app/api/schemas/common.py`: campo opzionale additivo `disposition`.
- Nessuna migrazione, nessun cambiamento a `is_resolved`, regole o
  suppressioni: un'etichetta non crea suppressione globale né modifica
  automatica della regola.

Test: `tests/integration/test_alert_disposition.py` (Postgres reale: RBAC,
audit, correzione, 409, 422, redazione, nessuna suppressione) e E2E reale
(TP -> replay idempotente -> FP con correzione -> 409 su revisione stale ->
alert non risolto e lista suppressioni invariata).

Limiti: la UI disposition non è stata modificata né visualizzata; l'audit
delle disposizioni è verificato via DB/API, non tramite un endpoint audit
dedicato specifico.

## 6. Comandi, exit code ed evidenze

Ambiente test/integrazione: Postgres/Redis disposable
`postgresql+asyncpg://postgres:password@127.0.0.1:25432/aegis_test` e
`redis://127.0.0.1:26379/0` (DB Redis test `/15`), `REQUIRE_INTEGRATION=1`,
`AEGIS_ENROLL_TOKEN_FILE` rimosso dall'ambiente.

| Comando | Exit code | Esito / evidenza |
|---|---|---|
| `python -m pytest tests -q --no-cov` (suite Brain completa, env sopra) | 0 | **1150 passed, 8 skipped, 28 warnings in 126.72s**; raw `raw/brain-phase2-full-suite-2026-12-25.txt` |
| `python .e2e_phase2.py` contro uvicorn `127.0.0.1:28081` e syslog `127.0.0.1:28082` (DB `aegis_e2e_test`, Redis disposable) | 0 | **ALL PASS**: setup admin una-tantum, pipeline state, UDP RFC5424 NIL, `syslog_events`, malformed 422, ingest Windows con 6 alert Sigma, provenance, disposition lifecycle, OSINT invalid 400, SentinelX verdicts/rules; raw `raw/brain-phase2-e2e-2026-12-25.txt` |
| `python -m alembic upgrade head` e `downgrade base` su DB disposable `aegis_mig_test` | 0 / 0 | schema creato e rimosso; resta solo `alembic_version`; raw `raw/brain-phase2-migrations-2026-12-25.txt` |
| `python -m ruff check` sui file modificati | 0 | `All checks passed!` |
| `git diff --check` dal worktree | 0 | nessun errore |
| `python -m pip check` | 0 | `No broken requirements found.` |
| `python -m pip_audit -r requirements.txt` | 0 | `No known vulnerabilities found`; raw `raw/brain-phase2-pip-audit-2026-12-25.txt` |
| Test mirati eseguiti in precedenza nella stessa sessione con DB/Redis reali | 0 | SentinelX/OSINT `22 passed`; SIEM unit+listener `26 passed`; integrazione SIEM observability+listener `7 passed`; disposition `2 passed` |

Verifica di sicurezza proporzionata:

- Autorizzazione: endpoint disposition e pipeline richiedono autenticazione;
  test RBAC su disposition (utente non autorizzato `403`, senza token `401`,
  admin `200`) e test E2E `401` su `/ingest/pipeline` senza token.
- Validazione input: IP/dominio OSINT (`400`), payload ingest malformato
  (`422`), disposition non valida (`422`), revisione obsoleta (`409`).
- Segreti/log: errori OSINT sanitizzati (nessun URL/header/chiave);
  evidenze disposition con chiavi `token` redatte (`<redacted>`); nessuna
  chiave reale nei file o nei raw.
- Audit/provenienza: disposizioni in `AuditLog`; alert con provenance;
  requisiti residui nei test.
- Supply chain/statico: `pip check` e `pip-audit` puliti; nessuna nuova
  dipendenza aggiunta.

## 7. Risorse create/rimosse e limiti generali

- Create solo per questa verifica: rete Docker `brainv5-verify-net`,
  container `brainv5-verify-pg` (127.0.0.1:25432) e `brainv5-verify-redis`
  (127.0.0.1:26379) con relativi volumi anonimi, DB `aegis_mig_test`,
  `aegis_test`, `aegis_e2e_test`.
- Rimossi dopo i test: container, volumi anonimi e rete per nome esatto
  (verificato: nessun residuo `brainv5-*`); file temporanei E2E e log
  rimossi. Gli altri stack/container e `127.0.0.1:13000` non sono stati
  toccati.
- Non eseguiti / fuori portata: corpus operativo etichettato e metriche
  precision/recall/FP; test provider OSINT reali; test su target reali
  Windows/Linux per apply/rollback remediation; UI/frontend; test
  multi-worker/host reali; soak/load SIEM; i test nativi skippati dalla suite
  (8) non sono contati come passati.

## 8. Anti-FP, baseline statistiche e spiegabilità alert (2026-12-26)

Ambito: solo `aegis-brain/**` e questo documento; nessuna modifica a
frontend, sensori/agent, `NETWORK_FLOW`, schema/API condivisi, Kraken o
documenti condivisi. Worktree `feat/brain` partito pulito da `2ec07db`
(prima dei nuovi commit locali di questa sessione).

### 8.1 Percorso evento -> alert verificato

1. `POST /api/v1/telemetry/report` valida l'evento con `EventSchema` e lo
   persiste (telemetria/flow record) prima delle detection.
2. **Static rules** (`PROCESS_CREATED`): `ALL_RULES` -> `stamp_result` ->
   filtri allowlist/trust/canary esistenti -> `detection_context.fetch_context`
   (prevalenza/first-last seen) -> `build_evidence` -> punteggio cumulativo
   (CRITICAL 100, HIGH 50, MEDIUM 25, LOW 10; regole `confidence=low` = 10)
   -> `Alert` con `evidence["explanation"]`; cooldown per severità/regola.
3. **UEBA** (`ueba_engine` su Redis): first-seen processo, istogramma ora
   login UTC, rate DNS/TCP per minuto median/MAD; gate qualità flow, poi
   cooldown per protocollo/host; alert con baseline, soglia e spiegazione.
4. **Anomaly engine** (`cpu_usage`/`ram_usage`): storico Redis per agente e
   metrica -> z-score direzionale sopra soglia 3.0 -> corroborazione
   per-processo in `telemetry_service` (senza processo: LOW, low confidence,
   host-wide) -> cooldown per metrica/processo.
5. **Flow/SIEM**: `flow_detections.evaluate_flow` (Sigma + correlazione su
   flow normalizzato) e `siem_pipeline` (Sigma + correlazione su log
   normalizzati) -> `Alert` con evidenza e spiegazione; cooldown/dedup
   esistenti invariati.
6. **File event** (`file_event_service`): FIM e YARA -> alert MITRE con
   evidenza e spiegazione; rate-limit alert esistente invariato.
7. **Consumer Redis legacy** (`redis_consumer`): stesso formato di
   spiegazione per static max-rule, UEBA, anomalia e flow; la deduplica
   eventi/alert resta quella esistente, non modificata.

### 8.2 Modifiche implementate

- Nuovo `app/services/alert_explanation.py` (schema additivo
  `evidence["explanation"]`, `version: 1`): `facts` (valori osservati con
  `source`), `inferences` (conclusioni di regola/detector/scoring/identity),
  `unknowns` (campi mancanti o non calcolati), `severity {level, rationale}`
  e `confidence {level, rationale}` separati, `contributors` con regola/
  detector, severità, confidenza, descrizione e contributo al punteggio.
  I builder non sollevano eccezioni su campi opzionali mancanti e sono
  collegati a: statiche live, UEBA (live + consumer), anomalie (live +
  consumer), flow Sigma/correlazione, SIEM Sigma/correlazione, FIM/YARA,
  statiche del consumer legacy.
- `ueba.py`: `robust_score` accetta `min_scale` opzionale; il rate
  DNS/TCP passa `min_scale=1.0` (risoluzione di 1 evento/minuto) e mantiene
  la soglia 3.5. Con MAD=0 un passaggio 1 -> 2 eventi/min non e' piu' score
  10/HIGH (score 1.0); un burst resta anomalo dal quinto evento (score 4.0).
  Eventi con timestamp retrogrado non riavvolgono piu' stato/baseline;
  i minuti mancanti brevi (<=60 min) vengono rappresentati come bucket 0,
  una pausa >60 min o la scadenza dello stato (3600 s) azzera anche lo
  storico residuo e richiede warm-up; valori di storico non numerici/NaN/
  inf/negativi vengono ignorati. L'alert espone
  `threshold`, `baseline.scale_floor` e la mediana/MAD.
- `anomaly_engine.py`: input non finiti/non numerici/bool non vengono
  persistiti ne' valutati; lo storico Redis viene filtrato da membri
  malformati/NaN/inf prima di media/std; baseline costante (`std<=0`) resta
  fail-closed; il dict anomalia include `baseline {mean, std, samples,
  window_size, min_samples}`. `analyze` e `analyze_batch` condividono la
  stessa validazione.
- `telemetry_service.py`, `flow_detections.py`, `siem_pipeline.py`,
  `file_event_service.py`, `redis_consumer.py`: evidenza/explanation
  additiva; nessuna modifica a soglie, dedup, allowlist, cooldown o schema.

### 8.3 Classificazione dei casi (senza inventare ground truth)

- **FP riproducibili corretti**: (a) baseline rate piatta 1/min con MAD=0
  produceva un alert HIGH su un normale secondo evento nello stesso minuto
  (score 10); ora il pavimento di risoluzione 1/min lo tratta come benigno
  finche' il conteggio non supera 3.5 (5/min); (b) un evento ritardato di un
  minuto gia' chiuso riavvolgeva lo stato e inseriva nella baseline un
  bucket corretto/duplicato; ora viene ignorato senza mutare stato/storico;
  (c) un valore NaN/inf o una riga corrotta nello storico anomalie poteva
  restare in Redis e rendere media/std non finiti, producendo alert
  statistici fuorvianti; ora non viene persistito e lo storico viene
  filtrato; (d) gap lunghi di telemetria non azzeravano la baseline del
  rate; ora oltre 60 minuti si riparte da warm-up.
- **Casi benigni separati**: flow loopback-only, zero-byte/chiusi/troncati o
  da sensore degraded restano esclusi dai gate esistenti; l'uptick 1 -> 2
  eventi/min e' coperto da regressione dedicata. Le regole low-confidence
  continuano a pesare 10 nel punteggio cumulativo.
- **Casi malevoli non soppressi**: burst rate >=5/min, port sweep esterno,
  picchi con processo reale e regole statiche HIGH/CRITICAL restano alert;
  le regressioni esistenti e nuove verificano che il pavimento non alzi la
  soglia 3.5 ne' cambi la severity del detector.
- **Non classificabili**: manca un corpus operativo etichettato e
  autorizzato. Il valore recall 0,0705 del report esterno resta evidenza
  storica (`detection-quality-real.md`), non ground truth produttivo: non
  sono dichiarate precision/recall/FP rate ne' baseline per regola/fonte/OS.
  I test usano fixture negative/positive e casi candidati, non un campione
  statistico.

### 8.4 Remediation e approval gate

Verificato nel codice e dai test esistenti senza modifiche al flusso:
`/alerts/{id}/resolve` rifiuta con `409` una remediation non verificata;
`resolve-all` salta quelle non verificate; l'ACK non chiude l'alert; il
controllo di autonomia (`evaluate_action_autonomy` in `playbook_engine` e
`_execute_auto_remediation` nel consumer) lascia `kill_process` automatico
in `pending_approval` finche' il gate non lo consente. I test unitari
`test_remediation_truth.py` e `test_alert_resolve_truth.py` passano; i casi
che richiedono DB/Redis reali sono skippati in questa sessione perche' non
e' stato avviato uno stack disposable.

### 8.5 Comandi, esiti e limiti di questa sessione

Ambiente: Windows 11, Git Bash, Python venv `.venv315`; variabili
`AEGIS_ENROLL_TOKEN_FILE`, `DATABASE_URL`, `REDIS_URL`,
`AEGIS_TEST_REDIS_URL` rimosse dall'ambiente dei test unitari. Nessun
container/stack avviato o modificato; `http://127.0.0.1:13000/` non toccato.

| Comando | Exit code | Esito |
|---|---|---|
| `pytest tests/test_ueba.py tests/test_false_positive_gates.py tests/test_false_positive_regressions.py tests/test_detection_context.py tests/test_detection_quality.py tests/test_siem_pipeline.py tests/test_alert_explanation.py tests/test_siem_reliability.py tests/test_detection_hardening.py -q --no-cov` | 0 | **116 passed, 3 skipped, 20 warnings in 0.84s** |
| `pytest tests/test_network_coverage.py tests/test_event_pipeline.py tests/test_detection_rules.py tests/test_telemetry.py -q --no-cov` | 0 | **171 passed, 3 skipped, 20 warnings in 16.26s** |
| `pytest tests/test_remediation_truth.py tests/test_alert_resolve_truth.py -q --no-cov` | 0 | **8 passed, 21 skipped, 20 warnings in 0.47s** (integration DB/Redis skippati) |
| `python -m ruff check` sui file Brain modificati | 0 | `All checks passed!` |
| `python -m pip check` | 0 | `No broken requirements found.` |
| `git diff --check` dal worktree | 0 | nessun errore |

Limiti: i test DB/Redis di integrazione, soak, scala 5.000/s, multi-worker
e remediation reale non sono stati rieseguiti; provider OSINT reali e test
su host reali restano non verificabili qui. I nuovi test coprono benigno,
malevolo/burst, input mancanti/malformati, timestamp fuori ordine, gap e
storico anomalie corrotto; non sostituiscono il corpus anti-FP etichettato.
