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

## 9. Verifica integrazione Redis/DB, compatibilità e misure (2026-12-26)

Ambito: solo `aegis-brain/**` e questo documento. Branch `feat/brain`, base
`6f89368` (piu' `26ae6ab`), nuovo commit codice `613e5b4`; nessuna modifica a
frontend, sensori/agent, `NETWORK_FLOW`, schema/API condivisi, Kraken o
documenti condivisi. `http://127.0.0.1:13000/` e gli stack/container live non
sono stati usati, riavviati o modificati.

### 9.1 Risorse disposable

Porte 25433 e 26380 verificate libere; nessun container `brainint-*`
presente prima della prova. Creati solo:

- `brainint-20261226-pg`: `postgres:16-alpine`, `127.0.0.1:25433->5432`,
tmpfs, DB `aegis_test`;
- `brainint-20261226-redis`: `redis:7-alpine`, `127.0.0.1:26380->6379`,
password di test, tmpfs, nessuna persistenza.

Nessun volume nominato creato. Entrambi i container sono stati rimossi a fine
verifica per nome esatto; controllo finale: nessun residuo `brainint-*`.

### 9.2 Integrazione e compatibilità verificata

Nuovo `aegis-brain/tests/integration/test_alert_explanation_compat.py`
(Postgres e Redis reali disposable, `REQUIRE_INTEGRATION=1`):

1. **Round-trip DB/API/OCSF**: alert nuovi con spiegazione completa
   (`version`, `facts`, `inferences`, `unknowns`, `severity`,
   `confidence`, `contributors`), alert legacy senza `explanation` e
   spiegazione parziale vengono letti da `GET /api/v1/telemetry/alerts`,
   dettaglio e export OCSF con gli stessi campi e valori; nessuna
   riscrittura del payload legacy.
2. **Evidenza malformata**: prima della correzione una riga con `evidence`
   lista/stringa causava `500` su `GET /alerts` (`ValidationError` di
   `AlertResponse`). Ora `_safe_alert_evidence`/`_alert_model_data` in
   `app/api/v1/telemetry.py` normalizzano a `None` solo per la risposta
   (con warning), senza mutare la riga ne' lo schema condiviso; lista,
   dettaglio e `PATCH resolve` rispondono `200`; un oggetto con
   `explanation` malformata resta un campo opaco additivo ed e' restituito
   invariato; OCSF resta `200`.
3. **Producer anomalie reale**: 20 campioni baseline variabili (49.5/50.5) e
   uno spike a 99.0 via `telemetry_service.process_telemetry` con Redis e
   Postgres reali producono un alert `statistical_anomaly` `LOW`,
   `confidence: low`, senza attribuzione di processo; l'explanation contiene
   i fatti della baseline e l'unknown `process.attribution`; il dettaglio
   API restituisce la stessa spiegazione persistita.
4. **Consumer Redis legacy reale**: `RedisConsumer._process_raw` con Redis
   reale e sessione DB reale su evento `PROCESS_CREATED` mimikatz persiste un
   alert con `evidence["explanation"]` versione 1, `contributors` e
   severità coerente; il dettaglio API la rilegge identica. Nel test
   l'enrichment asincrono AI/OSINT e' sostituito da un no-op per isolare la
   catena detection/storage/API.
5. **Redis corrotto**: tipo errato sulla chiave di stato UEBA, campo `count`
   non numerico, storico rate con valori non numerici/NaN/inf/negativi,
   membri anomalia corrotti e chiave anomalia di tipo errato non causano
   crash ne' verdetti piu' forti; i record vengono ripuliti/riavviati con
   warning e warm-up. `ueba.py` ripara lo stato di rate di proprieta'
   (`_parse_count`, reset di `state/hist/events` su tipo o conteggio
   corrotto); `anomaly_engine.py` elimina e ricrea la propria chiave storico
   su `ResponseError`. Regressione unitaria aggiunta in
   `tests/test_ueba.py::test_rate_corrupt_count_resets_bucket_without_alert`.

### 9.3 Compatibilità consumer

- `evidence["explanation"]` e' additiva dentro il JSON `evidence`; i campi
  esterni esistenti (`source`, `rules`, `process`, `identity`, `network`,
  `provenance`, `prevalence`, `context`, `verdict`, ecc.) non cambiano. Gli
  alert preesistenti senza `explanation` e le spiegazioni parziali restano
  leggibili.
- Ispezione del frontend (`frontend/src/components/pages/AlertsTable.tsx`):
  `isObject(alert?.evidence)` e `buildEvidenceRows` leggono solo campi noti;
  `explanation` non e' consumata ne' iterata, quindi non rompe la lista o il
  dettaglio. Non e' stato eseguito un browser ne' modificato il frontend.
- Consumer Brain verificati senza modifiche: export OCSF (non usa
  `evidence`), dettaglio/lista/resolve, enrichment/disposition/SentinelX
  (ignorano o preservano il nuovo campo). Nessun consumer esterno alla
  ownership richiede una modifica.
- Contratto per un futuro consumer: `evidence.explanation` oggetto
  versionato (`version: 1`), con `facts[]` (valori osservati + `source`),
  `inferences[]`, `unknowns[]`, `severity {level, rationale}`,
  `confidence {level, rationale}`, `contributors[]`; i consumer devono
  accettare campi mancanti/parziali e versioni sconosciute come additive.

### 9.4 Misura prudente delle prestazioni

Script temporaneo isolato (rimosso dopo la prova), seed/workload sintetico:
un evento `PROCESS_CREATED` benigno con 1 regola statica HIGH (punteggio 50)
vincente (`S001`) e contesto prevalenza; per ogni alert si eseguono
`build_evidence` + (solo modalita' `with`) `build_static_explanation` +
`json.dumps(..., separators=(",", ":"), default=str)`. Nessun DB, Redis,
FastAPI, frontend o rete; 20.000 alert per ripetizione, 7 ripetizioni,
200 warm-up, ordine alternato, 300 alert trattenuti per la memoria
`tracemalloc`. Due esecuzioni indipendenti:

| Metrica (per alert) | Senza explanation | Con explanation | Delta |
|---|---:|---:|---:|
| Latenza wall mediana (ms) | 0,0085 / 0,0075 | 0,0457 / 0,0432 | +0,0372 / +0,0357 |
| CPU processo mediana (ms) | 0,0086 / 0,0070 | 0,0445 / 0,0398 | +0,0359 / +0,0328 |
| Payload JSON (byte) | 576 | 2.848 | +2.272 (4,9x) |
| Memoria trattenuta `tracemalloc` (KiB) | 2,10 | 10,32 / 10,31 | +8,22 |
| Picco `tracemalloc` per 300 alert (KiB) | 630,1 | 3.096,9 / 3.095,2 | +2.466,8 |

RSS mediano delta: 0 / 0,0039 MiB (risoluzione troppo grossa per essere
usata come stima memoria). Baseline RSS processo ~21,66 MiB. Su Windows
`process_time` e' quantizzato (~15,6 ms per tick) e le mediane tra le due
esecuzioni variano ~7-12%; i valori assoluti valgono solo per questo host e
solo per il percorso puro misurato. Non sono misurati latenza/CPU/throughput
di Brain completo, DB/Redis, coda, multi-worker, soak o stack totale: non
estrapolare da questa micro-misura il consumo dello stack.

### 9.5 Valutazione detector e copertura test

Copertura esplicita verificata nella suite:

- baseline costante anomalia (`std<=0` fail-closed):
  `test_false_positive_gates.py::test_anomaly_engine_rejects_non_finite_values_and_poisoned_history`;
- MAD=0 con pavimento di risoluzione rate: `test_ueba.py::test_robust_statistics_median_and_mad`
  e `test_rate_benign_uptick_does_not_alert_with_zero_mad_floor`;
- eventi fuori ordine: `test_rate_out_of_order_event_does_not_rewind_state`;
- gap brevi e lunghi: `test_dns_and_tcp_rate_baseline_and_cooldown` e
  `test_rate_long_gap_resets_baseline_instead_of_alerting`;
- stato scaduto/reset storico: `test_rate_expired_state_resets_stale_history`
  e `test_redis_restart_resets_to_cold_start`;
- input invalidi/storico corrotto: `test_malformed_event_does_not_raise`,
  `test_rate_history_ignores_malformed_values`,
  `test_anomaly_engine_rejects_non_finite_values_and_poisoned_history`,
  `test_anomaly_batch_skips_invalid_values_without_persisting_them` e
  `test_rate_corrupt_count_resets_bucket_without_alert`.

Non viene dichiarato alcun miglioramento di precision/recall/FP: manca un
corpus operativo etichettato e autorizzato. Il valore storico 0,0705 resta
un dato storico, non prova corrente. Formato minimo proposto per il corpus
(non raccolto qui, nessun dato inventato): JSONL con un caso per riga,
`schema_version`, `case_id`, `label` (`benign`/`positive`),
`label_source`/`confirmed_by`, `captured_at`, `host_id` pseudonimizzato,
`os`, `sensor_version`, `event` normalizzato (o hash + riferimento allo
store autorizzato) e `alert` prodotto all'epoca (regola/detector, versione,
severita', evidenza senza explanation), `provenance`/autorizzazione e
eventuale flag di redazione PII/segrete. Servono casi benigni e positivi
per regola/detector/OS, con holdout dichiarato, prima di qualunque claim.

### 9.6 Comandi, esiti, skipped e warning

Ambiente: Windows 11, Git Bash, venv `.venv315`; Postgres/Redis disposable
sopra; `AEGIS_ENROLL_TOKEN_FILE` rimosso; `REQUIRE_INTEGRATION=1` per
l'integrazione. Comandi eseguiti da `.tmp/brain-wt/aegis-brain` con
`../../../.venv315/Scripts/python.exe -m pytest`:

| Comando / file | Exit code | Esito |
|---|---|---|
| `pytest tests/integration -q -p no:cacheprovider --no-cov -rs` | 0 | **157 passed, 20 warnings in 96.15s** (152 esistenti + 5 nuovi) |
| `pytest tests/test_ueba.py tests/test_false_positive_gates.py tests/test_false_positive_regressions.py tests/test_detection_context.py tests/test_detection_quality.py tests/test_siem_pipeline.py tests/test_alert_explanation.py tests/test_siem_reliability.py tests/test_detection_hardening.py tests/test_fim_yara.py tests/test_alert_policy.py tests/test_execution_trust.py tests/test_remediation_truth.py tests/test_alert_resolve_truth.py -q -p no:cacheprovider --no-cov -rs` | 0 | **169 passed, 3 skipped, 20 warnings in 7.17s** |
| `pytest tests/test_telemetry.py -q -p no:cacheprovider --no-cov -rs` | 0 | **1 passed, 20 warnings in 1.09s** |
| `pytest tests/test_false_positive_gates.py tests/test_false_positive_regressions.py tests/test_alert_explanation.py tests/test_ueba.py tests/integration/test_alert_explanation_compat.py -q -p no:cacheprovider --no-cov` | 0 | **58 passed, 20 warnings in 2.88s** (dopo l'ultima correzione anomalia) |
| `python -m ruff check` sui 5 file modificati | 0 | `All checks passed!` |
| `git diff --check` dal worktree | 0 | nessun errore (solo warning LF->CRLF di Git) |

Skipped: 3 test YARA in `tests/test_fim_yara.py` (righe 16, 27, 38),
motivo `yara-python is unavailable on this Python/platform`; gli altri test
FIM/DB sono passati. Warning: 20 `DeprecationWarning` da
`slowapi/extension.py:720` (`asyncio.iscoroutinefunction` deprecato); non
legati alle modifiche. Prerequisiti integrazione: DB `aegis_test` e Redis
disposable raggiungibili, `REQUIRE_INTEGRATION=1`, variabili
`DATABASE_URL`/`TEST_DATABASE_URL`/`REDIS_URL`/`AEGIS_TEST_REDIS_URL`
assegnate ai servizi disposable. Test non eseguiti qui: YARA nativo,
provider OSINT reali, host reali, soak/scala/multi-worker, remediation
reale, browser/UI.

### 9.7 Esito per gate

| Gate | Esito | Motivo |
|---|---|---|
| Integrazione Redis/DB | **PASS** | 157 test integrazione passati su Postgres/Redis reali disposable; nuovi round-trip/compatibilita' e corruzione Redis coperti; risorse rimosse |
| Compatibilita' consumer | **PASS** | Payload nuovi/legacy/parziali/malformati verificati via DB/API/OCSF/resolve; fix 500 su evidence non-oggetto; frontend/consumer ispezionati, nessuna modifica esterna necessaria (UI non eseguita in browser) |
| Regressioni detector | **PASS** (test) / **BLOCKED** (FP/precision/recall) | Suite e casi limite verdi (3 skipped YARA); nessun corpus etichettato autorizzato, quindi nessun claim su falsi positivi o metriche operative |
| Misurazione prestazioni | **PASS** (costo isolato spiegazione) / **BLOCKED** (end-to-end stack) | Micro-misura ripetibile con/senza explanation su 20.000 alert x7 x2 esecuzioni: +~0,033-0,037 ms CPU/wall e +2.272 byte payload per alert; memoria `tracemalloc` ~2,1 -> 10,3 KiB/alert; nessuna stima end-to-end Brain/stack |

Limiti finali: il corpus operativo etichettato/autorizzato resta il blocker
principale per FP/precision/recall; i valori 0,0705 e i conteggi storici non
sono usati come prova corrente; Aegis non e' dichiarato GA e la corsia non e'
chiusa come "FP risolti".

## 10. Robustezza correlazioni, qualità alert endpoint e remediation no-PID (2026-12-26)

Commit locali non pushati sul branch `feat/brain`: `4f7843d`
(caricamento correlazioni e `source_event_ids`), `f15de58` (alert del
correlation engine endpoint), `dd80596` (guard no-PID sulla remediation).

### 10.1 Modifiche implementate

1. **Caricamento correlazioni fail-soft** (`app/services/correlation.py`):
   prima un singolo YAML malformato o un `threshold`/`window_seconds` non
   numerico poteva far fallire l'intero `load_correlation_rules`, spegnendo
   la detection SIEM in `siem_pipeline._detect_and_alert`. Ora ogni documento
   viene caricato in modo indipendente, i campi lista scalari vengono
   normalizzati o la regola viene scartata come `unsupported`, e
   `_eval_sequence` legge il contatore senza assumere un intero valido.
2. **Riferimenti agli eventi originali** (`correlation.py`,
   `siem_pipeline.py`, `flow_detections.py`, `alert_explanation.py`):
   `CorrelationMatch` porta `source_event_ids` (max 50, lista Redis con TTL
   fisso della finestra, fail-open), incluso in `to_dict`, nell'evidenza
   degli alert SIEM/flow e nelle spiegazioni come fatto
   `correlation.source_event_ids`; l'evidenza riporta anche il conteggio.
3. **Qualità alert del correlation engine endpoint**
   (`app/rules/correlation_engine.py`, `alert_explanation.py`): brute force,
   lineage e beacon ora emettono evidenza strutturata con provenienza
   `correlation-engine`, facts, `pid`/lineage, campi MITRE canonici (TA0006/T1110,
   TA0011/T1071; per lineage tattica/tecnica/severità della coppia canonica
   trovata, non più CRITICAL fisso) e spiegazione con `facts`, `inferences`,
   `unknowns`, `rationale` e `contributors`. Il marker del parent flaggato è
   JSON con metadati MITRE; resta compatibile con il vecchio valore `"1"`
   senza inventare tecnica. L'unknown `correlation.prior_event_ids` resta
   dichiarato.
4. **Remediation approvata senza PID** (`app/services/playbook_engine.py`):
   un `kill_process` approvato su alert senza `alert.pid` non viene più
   accodato con `pid=None`; la remediation passa a `failed` con dettaglio
   `No PID available`, audit `auto_remediation_approval` con
   `result_status=failed` e `delivery_id=None`, nessun comando all'agente e
   replay idempotente. Approvazioni e livelli di autonomia non cambiano.

### 10.2 Test effettivi (Python globale 3.15.2, pytest 9.2.0)

Ambiente: Windows 11, Git Bash, worktree `.tmp/brain-wt`, `AEGIS_ENROLL_TOKEN_FILE`
rimosso. Il venv `.venv315` non esiste in questa sessione.

| Comando / file | Exit code | Esito |
|---|---|---|
| `pytest tests/test_correlation_engine.py tests/test_siem_pipeline.py tests/test_siem_reliability.py tests/test_alert_explanation.py tests/test_correlation_alerts_quality.py -q -p no:cacheprovider --no-cov` | 0 | **59 passed** |
| `pytest tests/test_detection_quality.py tests/test_detection_hardening.py tests/test_detection_rules.py tests/test_siem_pipeline.py tests/test_siem_reliability.py tests/test_netflow_collector.py tests/test_correlation_engine.py tests/test_correlation_alerts_quality.py tests/test_alert_explanation.py tests/test_approval_gate.py tests/test_remediation_truth.py tests/test_command_queue.py -q -p no:cacheprovider --no-cov -rs` | 0 | **279 passed, 10 skipped** |
| `pytest tests/test_approval_gate.py tests/test_remediation_truth.py tests/test_alert_resolve_truth.py -q -p no:cacheprovider --no-cov` | 0 | **34 passed, 21 skipped** |
| Integrazione disposable Postgres 16 + Redis 7 (`aegis-brain-verify-20261226-pg`/`-redis`, porte 25433/26380, DB `aegis_test`): `pytest tests/integration/test_siem_ingest.py tests/integration/test_approval_gate_api.py tests/integration/test_alert_disposition.py -q -p no:cacheprovider --no-cov` con `REQUIRE_INTEGRATION=1` | 0 | **35 passed** |
| Integrazione disposable (stessa coppia ricreata): `pytest tests/integration/test_siem_ingest.py -q -p no:cacheprovider --no-cov` con `REQUIRE_INTEGRATION=1`, dopo l'aggiunta dell'assert su `source_event_ids` | 0 | **29 passed** |
| `python -m ruff check` sui file modificati | 0 | `All checks passed!` |
| `git diff --check` | 0 | nessun errore |

Nuovi test aggiunti: 10 (3 caricamento correlazioni, 2 `source_event_ids`, 4
qualità alert endpoint, 1 remediation no-PID), più l'assert su
`source_event_ids` nel test di integrazione SIEM. Skipped nella suite mirata: 5
`Database not available` (`test_detection_quality.py`, `test_remediation_truth.py`),
5 `real Redis is required for delivery tests` (`test_command_queue.py`).
Warning: 21 per esecuzione, OpenTelemetry/FastAPI e 20 da `slowapi`
(`asyncio.iscoroutinefunction` deprecato); non legati alle modifiche.
Contenitori disposable fermati e rimossi; stack live `127.0.0.1:13000` e
altri stack non toccati.

### 10.3 Esito per gate

| Gate | Esito | Motivo |
|---|---|---|
| Robustezza caricamento correlazioni | **PASS** (test) | YAML malformati e valori non numerici isolati; test unit su regole sorelle e sequenze |
| Qualità alert correlazione endpoint | **PASS** (test/contratto) / **BLOCKED** (FP) | Evidenza, spiegazione e MITRE verificati su FakeRedis/FakeDB; integrazione Redis/DB verifica `source_event_ids`; manca corpus per FP |
| Remediation approvata no-PID | **PASS** (test) / **BLOCKED** (host reali) | Guard e audit verificati; nessun invio all'agente; apply/rollback reale non verificato |
| Integrazione Redis/DB | **PASS** | Test SIEM e approval/disposition su Postgres/Redis disposable, risorse rimosse |
| FP/precision/recall | **BLOCKED** | Nessun corpus operativo etichettato/autorizzato; nessun claim |
| Prestazioni end-to-end | **BLOCKED** | Non rimisurate in questa sessione; la lista `source_event_ids` aggiunge operazioni Redis O(1) per evento che matcha una regola, senza stima misurata |

Limiti: i test unit usano FakeRedis/FakeDB per il correlation engine
endpoint; non sono stati eseguiti browser/UI, provider OSINT reali, host
reali per remediation, soak o scala multi-worker. Le modifiche sono
additive nell'evidenza degli alert (nuovi campi `source_event_ids`,
`source_event_ids_count` e fatti di spiegazione); nessun handoff necessario
verso altri componenti.

## 11. Resilienza DLQ, correlation engine HTTP E2E, hardening incidenti e gate OSINT (2026-12-26)

Commit locali non pushati sul branch `feat/brain`: `c9f0b46` (coda/DLQ e
riconciliazione remediation), `ea649fd` (correlation engine sul report HTTP),
`dd3f0a1` (validazione assegnatari e rimozione N+1 incidenti), `4546b76`
(test OSINT senza credenziali), `45998d0` (regressione errore DB sugli
incidenti).

### 11.1 Modifiche implementate

1. **Coda Redis, DLQ e riconciliazione remediation**
   (`app/services/command_queue.py`, `app/services/playbook_engine.py`,
   `app/api/v1/telemetry.py`): gli script Lua di pop, ack, reap e processing
   usano `pcall(cjson.decode, raw)` e spostano payload corrotti o malformati
   in DLQ senza crash né perdita silenziosa; i payload legacy validi restano
   consegnabili e ackabili. Il pop detail espone i delivery ID finiti in DLQ
   con motivo (`max_deliveries` o `corrupt`) e la metrica
   `aegis_commands_dlq_total`; la riconciliazione persiste gli ID dead-lettered
   validi nella lista Redis `aegis:commands:{agent}:dlq:reconcile`, marca le
   remediation `queued` come `failed` con marker di dettaglio e audit
   `remediation_dead_lettered`, lasciando l'alert aperto. Un errore DB
   transitorio conserva gli ID pending per il retry; ripetizioni e ID già
   processati sono idempotenti; nessun replay cieco o invio di comandi non
   autorizzati.
2. **Correlation engine sul percorso HTTP**
   (`app/services/telemetry_service.py`, `app/rules/correlation_engine.py`):
   `process_telemetry` invoca `correlation_engine.analyze` anche per
   `PROCESS_CREATED` e `SYSLOG_NETWORK` dal report HTTP, non solo dal
   consumer Redis; il ping beacon propaga `event_id`, `hostname`, `pid`,
   `user`, `provenance` e `quality`. La chiamata resta fail-open. L'E2E usa
   Postgres e Redis reali disposable e verifica brute force, lineage (coppia
   sospetta e ramo `previously_flagged_parent`) e beacon con payload
   controllati, inclusi persistenza alert, campi sorgente, provenienza,
   MITRE, severity, confidence, evidenza strutturata e spiegazione
   (`facts`, `inferences`, `unknowns`, `rationale`, `contributors`).
3. **API incident/cases** (`app/api/v1/incidents.py`): create e update
   validano che l'assegnatario esista, sia attivo e abbia ruolo `admin` o
   `analyst`; un utente non operatore riceve 403. L'audit di creazione
   include `assignee_id` e `agent_id`; l'update registra
   `previous_assignee_id`, `assignee_changed` e `assignee_id`, compreso il
   caso `assignee_id: null`. La serializzazione usa query batch per alert,
   utenti e agenti invece di N+1; la lista tollera `agent_id` non UUID
   (`kraken`) senza rompersi. Il test di regressione su errore DB verifica
   una risposta 500 generica, nessun dettaglio interno esposto e sessione
   ancora utilizzabile.
4. **Remediation reale e gate di sicurezza**: nessun indebolimento di
   approvazioni, audit, idempotenza o autonomia. Una remediation partita in
   coda e poi dead-lettered passa a `failed` e resta non verificata; l'alert
   resta aperto. Non essendo disponibili host Windows/Linux isolati e
   autorizzati, la prova runtime apply/rollback resta `BLOCKED` e non è
   sostituita da mock.
5. **OSINT, YARA e provider**: i test verificano `/osint/ip` senza chiavi
   provider (`SHODAN_API_KEY`, `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`
   assenti) con `api_key_not_configured`, verdetto `unknown`/`degraded`, TTL
   cache breve e 401 anonimo; per il dominio senza chiave e con DNS fallito
   il verdetto resta `unknown`/`degraded`. `yara-python` e `dnsmasq` non sono
   installati: i test nativi restano skipped e il gate nativo non è dichiarato
   superato; nessun servizio a pagamento introdotto.

### 11.2 Test effettivi (Python globale 3.15.2, pytest 9.2.0)

Ambiente: Windows 11, Git Bash, worktree `.tmp/brain-wt`, `AEGIS_ENROLL_TOKEN_FILE`
rimosso; Postgres 16 e Redis 7 disposable `aegis-brain-verify-20261226-pg`
(porta 25433, DB `aegis_test`) e `-redis` (porta 26380), poi rimossi.
Variabili per l'integrazione: `TEST_DATABASE_URL` e `DATABASE_URL` verso il DB
disposable, `REDIS_URL`/`AEGIS_TEST_REDIS_URL`, `REQUIRE_INTEGRATION=1`.

| Comando / file | Exit code | Esito |
|---|---|---|
| `pytest` su 11 file mirati: `test_command_queue.py`, `test_command_queue_reconciliation.py`, `test_incidents_api_hardening.py`, `test_correlation_engine_e2e.py`, `test_correlation_alerts_quality.py`, `test_correlation_engine.py`, `test_osint_no_credentials.py`, `test_sentinelx_osint_provenance.py`, `test_soc_flow.py`, `test_approval_gate.py`, `test_remediation_truth.py` | 0 | **102 passed** |
| `pytest tests/integration/test_telemetry.py tests/test_telemetry.py tests/integration/test_siem_ingest.py` | 0 | **41 passed** |
| `pytest tests/integration/test_osint_no_credentials.py tests/test_sentinelx_osint_provenance.py tests/test_fim_yara.py tests/test_yara_feed.py` | 0 | **29 passed, 4 skipped** (`YARA_AVAILABLE=False`, `No module named 'yara'`; `dnsmasq` assente) |
| `pytest tests -q -p no:cacheprovider --no-cov -rs` con `REQUIRE_INTEGRATION=1` e DB/Redis disposable | 0 | **1243 passed, 8 skipped, 25 warnings in 150.48s** |
| `pytest tests/integration/test_incidents_api_hardening.py` dopo l'aggiunta della regressione errore DB | 0 | **4 passed, 21 warnings** |
| `python -m ruff check` sui file modificati/nuovi | 0 | `All checks passed!` |
| `git diff --check` | 0 | nessun errore di whitespace |

Skipped della suite completa: 4 test YARA (`yara-python` non disponibile) e
4 test `dnsmasq` (binario non installato). Un primo tentativo di suite senza
`DATABASE_URL` aveva 6 fallimenti ambientali in `test_retention_siem.py` e
`test_syslog_listener.py`, che aprono l'engine applicativo invece della sola
sessione di test; con il DB disposable assegnato anche a `DATABASE_URL` la
suite termina con exit 0. Il conteggio 1243 non include la regressione errore
DB aggiunta dopo (4 passed nel file mirato).

### 11.3 Esito per gate

| Gate | Esito | Motivo |
|---|---|---|
| Resilienza coda/Redis/DLQ | **PASS** (test Redis reale) | Payload corrotti, legacy, ack misto, retry e riconciliazione idempotente verificati su Redis disposable; nessun failover di cluster o soak misurato |
| Correlation engine Redis/DB | **PASS** (E2E controllato) / **BLOCKED** (ground truth) | Brute force, lineage e beacon verificati via HTTP su Postgres/Redis reali con payload controllati; manca un corpus etichettato per FP/precision/recall |
| API incident/cases | **PASS** (test API) | Assegnatari attivi/ruolo, 400/403, audit assegnazione, query costanti (N+1 rimosso), `agent_id` non UUID ed errore DB coperti; UI non eseguita |
| Remediation reale host | **PASS** (solo control-plane) / **BLOCKED** (runtime) | Chiusura alert solo con esito verificato e dead-letter -> failed con audit; nessun host isolato autorizzato per apply/rollback reale, nessun mock usato come host |
| OSINT provider reali | **PASS** (senza credenziali) / **BLOCKED** (provider reali) | Percorsi senza chiave esplicitamente `unknown`/`degraded`; nessuna credenziale/quota provider disponibile per la prova reale |
| YARA nativo e dnsmasq | **BLOCKED** | `yara-python` e binario `dnsmasq` assenti; skipped registrati, gate non dichiarato superato |
| FP/precision/recall | **BLOCKED** | Corpus operativo etichettato e autorizzato assente; nessun claim |
| Prestazioni end-to-end, soak, consumo | **NOT STARTED** | Non misurati in questa sessione; nessun claim di throughput, soak o consumo end-to-end |

### 11.4 Handoff Frontend

Nessuna modifica UI in questo turno. La validazione browser dei campi
additivi spetta al lavoro Frontend successivo; payload e comportamento attesi:

- `POST /api/v1/telemetry/report` con `SYSLOG_NETWORK` (brute force),
  `PROCESS_CREATED` (lineage) e `CONNECTION_ESTABLISHED` (beacon) risponde 200
  e persiste alert con `event_type` `correlation_bruteforce`,
  `correlation_lineage` o `correlation_beacon`. Il dettaglio alert espone
  `mitre_tactic_id`/`mitre_tactic_name`/`mitre_technique_id`/
  `mitre_technique_name`, `confidence` e `evidence`:
  `source="correlation-engine"`, `detector_kind`, `rule_id`, `event_id`,
  `event_time`, `event_type`, `hostname`, `agent_id`, `user`, `pid`,
  `parent_pid`, `parent_process_name`, `quality`, `provenance`,
  `event_provenance`, `confidence`, `mitre_techniques`, chiavi
  `correlation.*` e oggetto `explanation` (`version`, `facts`, `inferences`,
  `unknowns`, `rationale`, `severity`, `confidence`, `contributors`).
- Fatti attesi per detector: brute force `correlation.reason=
  failed_auth_threshold` con `count`, `threshold`, `window_seconds` e
  `process_name="syslog_auth"`; lineage `suspicious_parent_child` o
  `previously_flagged_parent` con `parent_process_name`/`child_process_name`
  e metadati del parent flaggato; beacon `periodic_connections` con
  `remote_host`, `samples`, `window_seconds`, `pid` e processo sorgente.
- `POST`/`PATCH /api/v1/soc/incidents`: `assignee_id` deve essere un utente
  attivo `admin` o `analyst`; assegnatario inesistente/inattivo/non operatore
  restituisce 400 `Assignee not found or inactive`, viewer 403,
  `assignee_id: null` rimuove l'assegnatario. Audit: `incident_create` con
  `assignee_id`/`agent_id`/`alerts`; `incident_update` con `assignee_id`,
  `previous_assignee_id`, `assignee_changed`. La lista incidenti mantiene
  `timeline`, `alert_count`, `agent_hostname`, `assignee`; per `agent_id`
  non UUID (`kraken`) `agent_hostname` è `null`.
- Un errore DB sulla lista incidenti risponde 500 generico con `detail`
  `Internal server error` e `request_id`, senza esporre l'eccezione: la UI
  deve mostrare errore e non interpretare la risposta come lista vuota.
- Per la coda non cambia il contratto HTTP di pop/ack; la riconciliazione
  interna produce remediation `failed` con audit `remediation_dead_lettered`
  e alert ancora aperto, visibile nelle viste remediation/audit esistenti.

### 11.5 Limiti residui

Nessun corpus operativo etichettato/autorizzato: FP, precision e recall
restano `BLOCKED`. Non sono disponibili host reali isolati/autorizzati per
apply/rollback remediation, credenziali o quota provider OSINT: quei gate
restano `BLOCKED`. Nell'ambiente globale Python 3.15 di questo giro
`yara-python` e `dnsmasq` erano assenti (test skipped, non PASS); la verifica
in ambienti supportati e' riportata nella sez. 12 e vale solo per quegli
ambienti. Non sono stati eseguiti browser/UI, soak, scala multi-worker o
misure end-to-end di throughput e consumo. Aegis e Brain non sono dichiarati
GA.

## 12. Consumer campi additivi, spiegazione SentinelX, finalizzazione alert e verifica YARA/dnsmasq in ambienti supportati (2026-12-26)

Commit locali non pushati sul branch `feat/brain` (base `a1e2390`):
`e486f1a` (spiegazione SentinelX e bus payload additivo), `26a82a3`
(finalizzazione alert da correlazione/telemetria/coda), `16ff090` (export
OCSF additivo).

### 12.1 Modifiche implementate

1. **Spiegazione verdetto SentinelX** (`app/services/alert_explanation.py`,
   `app/services/sentinelx.py`): `build_sentinelx_explanation` produce facts
   per indicatore/tipo/regola/verdetto/confidence/degraded/coverage/conflicts/
   freshness/contesto/proposta, inferences per verdetto/coverage/conflitto/
   proposta, unknowns per copertura provider, approvazione proposta,
   osservazione host e payload raw, rationales separati per severita' e
   confidence, contributor `rule`. `_create_verdict_alert` la salva in
   `evidence["explanation"]` in modo fail-soft; vale sia per l'enrichment
   degli alert sia per `observe_flow`.
2. **Payload bus realtime additivo** (`app/services/alert_bus.py`):
   `publish_alert` include `process_path`, `is_resolved`, `mitre_tactic_id`,
   `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name` ed
   `evidence` solo se JSON-serializzabile, conservando i campi legacy. Lo usa
   `_finalize_created_alerts` e `alert_enrichment.enrich_alert` dopo il commit
   degli alert SentinelX.
3. **Finalizzazione alert nuovi** (`app/rules/correlation_engine.py`,
   `app/services/telemetry_service.py`, `app/services/redis_consumer.py`):
   `analyze` e i tre detector restituiscono `List[Alert]` (fail-open `[]`).
   Il percorso HTTP colleziona gli alert di correlazione
   `PROCESS_CREATED`/`SYSLOG_NETWORK`, il ramo beacon `CONNECTION_ESTABLISHED`
   (con finalize prima del return), gli alert UEBA e `observe_flow`; il
   consumer Redis colleziona alert statici, UEBA, anomalie, network flow,
   SentinelX, flow detections e correlazione e chiama la finalizzazione dopo
   il commit. Gli eventi file restano sul percorso `file_event_service`
   esistente per evitare un doppio invio Telegram.
4. **OCSF additivo** (`app/services/ocsf.py`): `alert_to_ocsf` copia in
   `unmapped.aegis` `evidence["explanation"]` (oggetto) e
   `evidence["source_event_ids"]` (lista non vuota) quando presenti; gli
   alert legacy senza questi campi restano invariati. Lo schema descrive la
   mappatura additiva.
5. **Ispezione consumer Frontend (sola lettura, nessuna modifica)**:
   `AlertsTable.tsx` (`buildEvidenceRows` legge solo campi noti e ignora
   `explanation`, `source_event_ids` e chiavi `correlation.*`),
   `SentinelX.tsx` (usa `evidence.proposed_rule_id`/`proposed_state`, non
   `explanation`) e `useAlertNotifications.ts` (usa solo `type`, `id`,
   `severity`, `process_name`, `description` e invalida le query): i campi
   additivi non rompono i consumer attuali. Non e' stato eseguito un browser
   (Chrome assente) e lo stack live non e' stato usato come prova.
6. **Verifica nativa YARA e dnsmasq**: eseguita in ambienti supportati, non
   nel Python globale 3.15. Dettagli e raw in sez. 12.2.

### 12.2 Test effettivi (Python 3.13 venv YARA / Python 3.12 WSL; pytest 9.2.0)

Ambiente: Windows 11, Git Bash; Postgres disposable `127.0.0.1:25435`
(`aegis_test`) e Redis disposable `127.0.0.1:26382` (db 0/15) in WSL Ubuntu;
`AEGIS_ENROLL_TOKEN_FILE` rimosso e `REQUIRE_INTEGRATION=1`. Raw:
`docs/benchmarks/5.0/raw/brain-alert-consumer-2026-12-26.txt`,
`brain-yara-native-2026-12-26.txt`, `brain-dnsmasq-yara-2026-12-26.txt`.

| Comando / file | Exit code | Esito |
|---|---|---|
| `pytest tests/test_alert_explanation.py tests/test_alert_bus.py tests/test_ocsf.py tests/test_correlation_alerts_quality.py tests/test_sentinelx.py tests/integration/test_alert_explanation_compat.py tests/integration/test_correlation_engine_e2e.py tests/test_event_pipeline.py -q -p no:cacheprovider --no-cov -rs` | 0 | **64 passed, 1 warning** (nessuno skipped) |
| Python 3.13.14 + `yara-python 4.5.4` (Windows): `pytest tests/test_fim_yara.py tests/test_yara_feed.py -q -p no:cacheprovider --no-cov -rs` | 0 | **17 passed, 0 skipped** |
| WSL Ubuntu, Python 3.12.3, `dnsmasq 2.91`, `yara-python 4.5.4`: `pytest tests/test_fim_yara.py tests/test_yara_feed.py tests/test_policy_dnsmasq.py tests/test_policy_api.py::test_dns_sinkhole_rule_applies_and_rolls_back_via_api tests/test_policy_validation.py::test_state_machine_and_audit_transitions -q -p no:cacheprovider --no-cov -rs` | 0 | **21 passed, 0 skipped** |
| `ruff check` sui 15 file modificati/aggiunti | 0 | `All checks passed!` |
| `git diff --check` | 0 | nessun errore |
| `bash scripts/ws_check.sh d` | 0 | `docs-links ok` (1 ok, 0 failed, 0 skipped) |

Copertura aggiunta: `test_alert_explanation.py` (spiegazione SentinelX con
coverage degradata, conflitti, proposta, unknowns e rationales separati),
`test_alert_bus.py` (payload additivo con explanation/source_event_ids/MITRE,
fallback senza evidence JSON), `test_sentinelx.py` (explanation persistita
con proposta draft), `test_correlation_alerts_quality.py` (`analyze` restituisce
gli alert creati), integrazione `test_correlation_engine_e2e.py` (beacon HTTP
pubblica sul bus l'alert con explanation) e
`test_alert_explanation_compat.py` (consumer Redis legacy finalizza e
pubblica l'alert statico con explanation), `test_ocsf.py` (campi additivi e
retrocompatibilita'). La suite completa globale, la suite OSINT completa e i
test di queue/DLQ/incident/cases gia' verificati non sono stati ripetuti in
questo giro; `test_sentinelx_osint_provenance.py` eseguito senza DB ha dato
12 passed e 3 skipped per `Database not available` (skipped non contati come
PASS).

### 12.3 Esito per gate

| Gate | Esito | Motivo |
|---|---|---|
| Campi additivi consumabili (WS bus + export OCSF) | **PASS** (codice/test) | Payload bus e campi `unmapped.aegis` verificati su test unitari/integrati; consumer legacy tolleranti |
| Spiegazione SentinelX | **PASS** (codice/test) / **BLOCKED** (OSINT reale) | Facts/inferences/unknowns/rationales verificati; provider reali senza credenziali/quota |
| Finalizzazione alert correlazione/telemetria/coda | **PASS** (codice/test DB/Redis disposable) | Collect e finalize post-commit verificati; bus E2E beacon e consumer Redis |
| YARA nativo | **PASS** (ambienti supportati) | 17 passed su Windows Python 3.13 e 21 passed in WSL con `yara-python`; 0 skipped |
| dnsmasq reale | **PASS** (ambiente supportato WSL) | Regole sinkhole e rollback testati con `dnsmasq 2.91` reale; 0 skipped |
| Validazione browser/UI campi additivi | **BLOCKED** (non avviata) | Chrome/browser assente e Frontend fuori ownership; solo ispezione statica; stack live non usato come prova |
| OSINT provider reali | **BLOCKED** | Credenziali/quota provider assenti; nessun verdetto reale dichiarato |
| Remediation runtime apply/rollback | **BLOCKED** | Nessun host Windows/Linux isolato autorizzato; nessun mock usato come host |
| FP/precision/recall | **BLOCKED** | Corpus operativo etichettato/autorizzato assente; nessun ground truth inventato |
| Prestazioni end-to-end, soak, scala multi-worker, suite completa | **NOT STARTED** | Non misurati/rieseguiti in questo giro; nessun claim di throughput o consumo |

### 12.4 Handoff Frontend

Nessuna modifica UI in questo turno; la validazione browser resta al lavoro
Frontend successivo. Payload additivo disponibile:

- WebSocket `/api/v1/ws/alerts`: oltre a `type`, `id`, `severity`,
  `event_type`, `process_name`, `description`, `agent_id`, `timestamp` sono
  ora presenti `process_path`, `is_resolved`, `mitre_tactic_id`,
  `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name` e
  `evidence` (oggetto JSON, `null` se non serializzabile). Gli alert di
  correlazione, statici, UEBA e SentinelX possono portare
  `evidence.explanation`; i consumer devono accettare payload legacy e campi
  mancanti.
- REST lista/dettaglio alert: invariati nell'uso; il dettaglio continua a
  esporre `evidence.explanation` (inclusa la nuova spiegazione SentinelX con
  `facts` su regola/verdetto/coverage/conflicts/proposta e `unknowns` su
  approvazione/copertura) e `mitre_*`.
- Export OCSF: `unmapped.aegis.explanation` e
  `unmapped.aegis.source_event_ids` opzionali; gli export preesistenti senza
  questi campi restano validi.
- `AlertsTable.tsx::buildEvidenceRows` puo' aggiungere una sezione che mostra
  `explanation.facts`, `inferences`, `unknowns`, `severity.rationale` e
  `confidence.rationale`; `SentinelX.tsx` puo' mostrare coverage/conflicts e
  stato proposta dalla stessa struttura. Non modificato in Brain.

### 12.5 Limiti residui

YARA e dnsmasq sono verificati solo negli ambienti supportati sopra (Python
3.13/3.12 con dipendenze native); nell'ambiente globale Python 3.15 restano
skipped e non sono dichiarati PASS globali. Restano `BLOCKED` provider OSINT
reali, remediation runtime su host isolati e FP/precision/recall. Restano non
avviati browser/UI, soak, scala multi-worker, misure end-to-end e suite
completa. Brain e Aegis non sono dichiarati GA.

## 13. Suite completa, finalizzazione post-commit, Telegram strutturato, provider health e procedura prestazioni (2026-12-26)

data: 2026-12-26
branch: `feat/brain`
base: `5a1bcce`; commit locali non pushati: `5bd14b2` (finalizzazione e stato Redis), `91f5150` (Telegram test strutturato), `b5f9a84` (SentinelX provider health), `09221d5` (compatibilita' legacy/malformati), `96f3919` (microbenchmark spiegazione)
ambito: solo `aegis-brain/**` e documenti/raw Brain; nessuna modifica a Frontend, agenti/sensori, Kraken, schema condiviso o stack live

### 13.1 Modifiche implementate

1. **Finalizzazione alert dopo commit e stato Redis**
   (`app/services/telemetry_service.py`, `app/rules/correlation_engine.py`,
   `app/services/event_dedup.py`, `app/services/siem_store.py`,
   `app/services/siem_pipeline.py`, `app/services/file_event_service.py`,
   `app/services/redis_consumer.py`, `app/api/v1/telemetry.py`):
   - tutti i percorsi alert (statici, correlazione, UEBA, flow, SentinelX,
     FIM/YARA, coda) raccolgono gli alert e eseguono playbook, Telegram,
     bus WebSocket e pubblicazione solo dopo il commit; su commit fallito
     cancellano le chiavi di soppressione e ripristinano lo stato di
     correlazione (brute force e lineage) con callback di rollback;
   - `siem_store.store_events` salta gli `event_id` gia' presenti, quindi un
     replay dopo fallimento di detection non duplica la riga grezza; il claim
     `siem:evt:{id}` viene rilasciato su detection failure e il bus viene
     pubblicato solo per alert committati;
   - `EventDedup.release` e' invocata su errore di processing per report
     singolo, batch normale e batch fast metrics; `file_event_service` non
     notifica piu' prima del commit e restituisce gli alert al chiamante;
     `redis_consumer` usa gli stessi callback e la stessa finalizzazione.
2. **Telegram test strutturato e audit**
   (`app/services/telegram_notifier.py`, `app/api/v1/telegram.py`):
   - `POST /api/v1/telegram/test` mantiene i campi legacy e aggiunge
     `delivered`, `provider_message_id`, `error_code`, `retryable` sia su 200
     sia su 502; gli errori HTTP/timeout/rete vengono classificati
     (`invalid_request`, `unauthorized`, `forbidden`, `not_found`,
     `rate_limited`, `provider_unavailable`, `client_error`, `timeout`,
     `network_error`, `token_missing`, `chat_id_missing`, `send_failed`);
   - token e chat id non compaiono in risposta, log o audit; ogni tentativo
     scrive audit `telegram_test` con i soli campi strutturati; il fallback
     400 -> testo semplice e il limite 5/min restano invariati.
3. **SentinelX provider health (prossimo gap della matrice Ember)**
   (`app/services/sentinelx.py`, `app/api/v1/sentinelx.py`):
   - `GET /api/v1/sentinelx/rules` aggiunge `provider_health`, mappa per
     `virustotal`, `abuseipdb`, `shodan`, `dns` con `provider`, `configured`,
     `requires_key`, `status`, `last_checked_at`, `last_success_at`,
     `last_error`, `timeout_s`;
   - lo stato deriva solo da configurazione e ultimi 200 report OSINT in
     cache: `missing` se la chiave manca, `unknown` se configurato ma mai
     usato, `ok` o codice d'errore sanitizzato dell'ultima verifica; nessuna
     chiamata esterna, nessun segreto esposto; `providers` booleani e
     `data.sources` restano invariati;
   - la matrice `docs/benchmarks/5.0/brain-ember-integration-response.md`
     e' aggiornata per #8 e #10.
4. **Compatibilita' OCSF/bus** (`tests/integration/test_alert_explanation_compat.py`,
   `tests/test_alert_bus.py`): verificati `unmapped.aegis.explanation` e
   `source_event_ids` per payload full/partial/legacy/malformato; il bus
   preserva i payload legacy senza evidence/MITRE e non inventa campi su
   `explanation` malformata.
5. **Procedura prestazioni** (`scripts/bench_alert_explanation.py`): script
   microbenchmark puro e riproducibile, non eseguito in questa sessione.

### 13.2 Test effettivi (Python globale 3.15.2, pytest 9.2.0)

Ambiente: Windows 11, Git Bash, worktree `.tmp/brain-wt`,
`AEGIS_ENROLL_TOKEN_FILE` rimosso; PostgreSQL 19 e Redis disposable WSL su
`127.0.0.1:25435` (DB `aegis_test`, utente `ilysm`, auth trust) e
`127.0.0.1:26382` (`REDIS_URL` DB 0, `AEGIS_TEST_REDIS_URL` DB 15). Variabili:
`TEST_DATABASE_URL` e `DATABASE_URL` verso il DB disposable,
`REDIS_URL`/`AEGIS_TEST_REDIS_URL`, `REQUIRE_INTEGRATION=1`.

| Comando / file | Exit code | Esito |
|---|---|---|
| `pytest tests -q -p no:cacheprovider --no-cov -rs` (suite completa) | 0 | **1274 passed, 8 skipped, 24 warnings in 153.36s** |
| `pytest` mirato su 13 file: finalizzazione, Telegram test/UX/notifier, compat explanation/alert bus, provider health, SIEM reliability/pipeline, correlation E2E, SentinelX provenance/OSINT, FIM/YARA | 0 | **118 passed, 3 skipped, 20 warnings in 8.54s** |
| `python -m ruff check` sui file modificati/nuovi | 0 | `All checks passed!` |
| `git diff --check` | 0 | nessun errore di whitespace |

Skipped della suite completa (exit 0 ma non PASS dei gate nativi in questo
ambiente): 4 test YARA (`yara-python` assente) e 4 test dnsmasq (binario
assente). Raw: `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26.txt` e
`docs/benchmarks/5.0/raw/brain-finalization-compat-2026-12-26.txt`. I 118 test
mirati includono i nuovi casi di finalizzazione su DB/Redis reali e i test
esistenti di ack/DLQ/payload legacy del consumer; non e' stato aggiunto un
nuovo E2E del consumer Redis file-event con rollback DB, che condivide
`handle_file_event` e i callback con il percorso HTTP verificato.

### 13.3 Esito per gate

| Gate | Esito | Motivo |
|---|---|---|
| Suite supportata completa Python 3.15 | **PASS** (suite eseguita, exit 0) | 1274 passed, 8 skipped dichiarati; gli skipped sono dipendenze native YARA/dnsmasq assenti in 3.15, non failure |
| Bus/finalizzazione post-commit | **PASS** (DB/Redis disposable) | SIEM replay senza duplicati, bus solo post-commit, rollback correlazione/soppressioni, FIM, dedup release singolo/batch/fast e retry verificati; consumer Redis aggiornato e test legacy/ack/DLQ verdi |
| OCSF/compatibilita' | **PASS** (test unit/integration/export) | Campi full/partial/legacy/malformati verificati via API, bus ed export; nessun campo inventato, consumer legacy tolleranti |
| Visualizzazione Frontend | **BLOCKED / non verificata** | Frontend fuori ownership; Chrome assente; handoff payload/mapping sotto, nessuna modifica o verifica browser |
| YARA/dnsmasq | **PASS solo ambienti supportati gia' documentati** | Windows Python 3.13 YARA e WSL Python 3.12 dnsmasq 2.91/YARA; in Python 3.15 restano skipped e non sono dichiarati PASS globali |
| OSINT provider reali | **BLOCKED** | Credenziali/quota assenti; `provider_health` usa solo configurazione e cache, nessuna chiamata live |
| Remediation runtime apply/rollback | **BLOCKED** | Nessun host Windows/Linux isolato autorizzato; nessun mock usato come host |
| Corpus anti-FP / precision-recall | **BLOCKED** | Corpus operativo etichettato/autorizzato assente; nessun ground truth inventato |
| Prestazioni end-to-end, soak, scala multi-worker | **NOT STARTED** | Solo procedura/script preparati; nessun benchmark o soak avviato in questa sessione |

### 13.4 Handoff Frontend

Nessuna modifica UI in Brain. Esempio payload WebSocket `/api/v1/ws/alerts`
(campi legacy + additivi; `evidence` puo' essere `null` su alert legacy):

```json
{
  "type": "alert",
  "id": 101,
  "severity": "HIGH",
  "event_type": "PROCESS_CREATED",
  "process_name": "powershell.exe",
  "process_path": "C:\\Temp\\powershell.exe",
  "description": "Encoded PowerShell command",
  "agent_id": "00000000-0000-0000-0000-000000000001",
  "timestamp": "2026-12-26T12:00:00+00:00",
  "is_resolved": false,
  "mitre_tactic_id": "TA0002",
  "mitre_tactic_name": "Execution",
  "mitre_technique_id": "T1059.001",
  "mitre_technique_name": "PowerShell",
  "evidence": {
    "source": "static-rules",
    "rules": [{"id": "AEGIS-S003", "version": "1.0", "severity": "HIGH", "confidence": "high", "description": "Encoded PowerShell command", "mitre": "T1059.001"}],
    "explanation": {
      "version": 1,
      "facts": [{"name": "process.name", "value": "powershell.exe", "source": "event"}],
      "inferences": [{"type": "rule_match", "statement": "Rule AEGIS-S003 matched at declared severity HIGH with confidence high: Encoded PowerShell command", "rule_id": "AEGIS-S003", "severity": "HIGH", "confidence": "high"}],
      "unknowns": [{"field": "identity.file_hash", "reason": "not reported by sensor"}],
      "severity": {"level": "HIGH", "rationale": "HIGH: cumulative rule weight 50 (thresholds MEDIUM>=25, HIGH>=50, CRITICAL>=100; low-confidence rules count 10); highest-declared rule AEGIS-S003 (HIGH, confidence=high) contributes 50."},
      "confidence": {"level": "high", "rationale": "High: the highest-declared contributing rule AEGIS-S003 declares confidence=high; 1 rule(s) matched. Detector confidence reflects rule specificity, not analyst confirmation."},
      "contributors": [{"kind": "rule", "id": "AEGIS-S003", "severity": "HIGH", "confidence": "high", "description": "Encoded PowerShell command", "contribution": 50, "version": "1.0", "mitre": "T1059.001"}]
    }
  }
}
```

Mapping UI atteso:

- sezione "Explanation" solo se `evidence.explanation` e' un oggetto con
  `version`; in assenza (alert legacy o malformato) non mostrare dati inventati;
- `facts`: etichetta `name` + valore + `source`; `inferences`: `statement` con
  badge `type` e, se presenti, `rule_id`/`severity`/`confidence`; `unknowns`:
  `field` + `reason` (mostrare come dati mancanti, non come esito negativo);
- `severity.rationale` e `confidence.rationale` in due blocchi separati;
  `contributors` con `id`, `contribution` e `description`;
- OCSF export: `unmapped.aegis.explanation` e
  `unmapped.aegis.source_event_ids` opzionali; `source_event_ids` e' presente
  solo se lista non vuota;
- `GET /api/v1/sentinelx/rules` ora espone `provider_health` (mappa per
  provider) con i campi sopra: stati `missing`/`unknown` non vanno mostrati
  come healthy; `last_error` e' un codice sanitizzato, non un messaggio con
  segreti;
- `POST /api/v1/telegram/test`: 200 `{status:"sent", detail, delivered:true,
  provider_message_id, error_code:null, retryable:false}`; 502
  `{detail, delivered:false, provider_message_id:null, error_code,
  retryable}` con audit `telegram_test`.

### 13.5 Procedura prestazioni e soak (non eseguita)

Distinguere sempre le tre misure:

1. **Microbenchmark puro della spiegazione** (solo CPU/JSON/`tracemalloc`,
   nessun DB/Redis/HTTP/stack):
   ```bash
   cd aegis-brain
   ../../../.venv315/Scripts/python.exe scripts/bench_alert_explanation.py \
     --json-out ../docs/benchmarks/5.0/raw/bench-alert-explanation.json
   ```
   Default: 20.000 alert per campione, 7 ripetizioni per modalita', 200
   warm-up per modalita', ordine alternato senza/con explanation, 300 oggetti
   trattenuti per `tracemalloc`. Eseguire solo in una finestra non concorrente;
   registrare host, Python e output JSON. Non e' il consumo dell'intero stack.
2. **Benchmark HTTP end-to-end** su stack dedicato (non quello live
   `127.0.0.1:13000`), con `scripts/bench_ingest.py`: usare `--dry-run` per
   controllare il piano, poi `--events`/`--concurrency`/`--batch-size` o
   `--hosts`/`--events-per-second`/`--duration-minutes` con
   `AGENT_ENROLL_KEY` dello stack dedicato e `--base` esplicito. Misura
   throughput e p50/p95/p99 includendo DB/Redis/HTTP.
3. **Soak multi-giorno** su stack pilot dedicato con `scripts/soak_7d.py`
   (`--agents 20 --duration 7d --base <dedicato> --out-dir <artefatti>`),
   con `AGENT_ENROLL_KEY`; il runner usa `pilot_soak.py`, campiona readiness,
   eventi persi e RSS container e fallisce su gap di continuita' o crescita
   oltre soglia. Non lanciare soak e benchmark in parallelo. In questa
   sessione nessuno dei tre comandi e' stato eseguito; i raw prestazionali
   restano da produrre in una finestra dedicata.

### 13.6 Limiti residui

Restano `BLOCKED` provider OSINT reali (credenziali/quota), remediation
runtime su host isolati autorizzati e corpus operativo etichettato per
FP/precision/recall. Restano non verificati in browser i campi additivi
(handoff sopra). YARA e dnsmasq restano PASS solo negli ambienti supportati
citati; in Python 3.15 sono skipped. Prestazioni end-to-end, soak, scala
multi-worker e consumo dell'intero stack restano `NOT STARTED`. Brain e Aegis
non sono dichiarati GA; nessun push, merge, tag o deploy e' stato eseguito.

## 14. Consumer Redis/file-event: idempotenza, rollback e release degli slot (2026-12-26)

### 14.1 Perimetro e modifiche

Branch `feat/brain`, worktree `.tmp/brain-wt`; commit base `4cfb258`. Modifiche solo in `aegis-brain/app/services/**` e test Brain, piu' questa documentazione, `STATUS.md` e raw. Nessuna modifica a frontend, sensori, Kraken, API/schema/migrazioni o file condivisi.

- `aegis-brain/app/services/redis_consumer.py`: prima della transazione, il consumer calcola la chiave evento (`event.event_id` oppure fingerprint del payload) e chiama `event_dedup.is_duplicate(agent_key, event_key)`. Un duplicato viene confermato (`ack`) senza effetti DB/alert/bus/Telegram/playbook, con metrica `aegis_events_duplicate_total`. Un errore pre-commit esegue i callback di rollback e rilascia il claim dedup; dopo un commit riuscito, un errore di bookkeeping (`observe_hist`/`llen`/gauge) ritorna `True` senza rilasciare il claim, evitando che un retry ricrei gli effetti. L'arricchimento alert (`_enrich_alert_async`) e' differito post-commit tramite callback; `_process_security_event`, `_process_network_flow_event` e `_process_file_event` propagano i callback di rollback.
- `aegis-brain/app/services/file_event_service.py`: corretto il fallback `event_id` per eventi legacy/OCSF senza `event_id` (`uuid.uuid5(...)` ora convertito in `str`, altrimenti `UnifiedEvent` sollevava `ValidationError` e l'evento veniva perso). `_RateWindow.release(kind)` libera lo slot FIM/YARA quando la transazione fallisce; `handle_file_event` accetta `rollback_callbacks`.
- `aegis-brain/app/services/telemetry_service.py`: propaga `rollback_callbacks` a `handle_file_event`, `observe_flow` e `evaluate_flow`.
- `aegis-brain/app/services/sentinelx.py`: `_release_cooldown` e callback di rollback in `observe_flow` e `handle_alert_verdicts` dopo il claim del cooldown, rilasciato se la creazione alert fallisce o il commit non avviene.
- `aegis-brain/app/services/flow_detections.py`: `evaluate_flow` registra callback di rilascio cooldown Sigma/correlazione.
- `aegis-brain/app/services/alert_enrichment.py`: rilascia i callback se il primo commit degli alert fallisce; una volta committati gli alert, svuota i callback affinche' un errore successivo di bookkeeping del report non liberi i cooldown.
- Test aggiunti in `tests/integration/test_alert_finalization_reliability.py`: E2E consumer Redis/file-event su PostgreSQL 19 e Redis 7 disposable con commit reale fallito e rollback (`test_redis_consumer_file_event_commit_failure_retry_and_replay_are_idempotent[True/False]`): nessun bus/Telegram/playbook, retry con 1 alert e 1 evento SIEM OCSF legacy classe 1001 con `event_id` UUID string, replay idempotente sotto dedup; `test_redis_consumer_post_commit_bookkeeping_error_keeps_dedup_claim`; `test_file_event_rate_slot_released_after_rollback_and_retry`; `test_sentinelx_flow_cooldown_released_on_rollback`; `test_flow_detection_cooldown_released_on_rollback`. Aggiornati `tests/integration/test_alert_explanation_compat.py` e `tests/test_event_pipeline.py` per rilasciare la chiave dedup nei test legacy/ack.

### 14.2 Evidenze eseguite

- Suite mirata consumer/alert/SentinelX/SIEM (15 file, inclusi i nuovi test): `150 passed, 20 warnings in 10.77s`, exit 0; raw `docs/benchmarks/5.0/raw/brain-consumer-reliability-targeted-2026-12-26.txt`.
- Suite completa Python 3.15.2 su PostgreSQL 19/Redis 7 disposable WSL (porte locali 25435/26382): `1280 passed, 8 skipped, 24 warnings in 135.04s (0:02:15)`, exit 0; raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26-consumer-reliability.txt`.
- Skipped dichiarati: 4 test YARA (`yara-python` assente in Python 3.15/Windows) e 4 test dnsmasq (binario assente in WSL). Non sono dichiarati PASS globali.
- `ruff check` sui 9 file sorgente/test modificati: `All checks passed!`, exit 0.
- Servizi disposable WSL fermati (`pg_ctl stop` e `redis-cli shutdown nosave`) e directory/log temporanei rimossi.

### 14.3 Esito per gate (aggiornamento)

| Gate | Esito | Motivo |
|---|---|---|
| Suite supportata completa Python 3.15 | **PASS** (suite eseguita, exit 0) | 1280 passed, 8 skipped dichiarati; skipped nativi YARA/dnsmasq |
| Consumer Redis/file-event + rollback DB | **PASS** (PostgreSQL/Redis disposable reali) | Dedup pre-transazione, ack duplicati senza effetti, retry/replay idempotenti, nessuna pubblicazione pre-commit, finalizzazione e OCSF legacy al commit effettivo, release slot rate/cooldown su rollback |
| Bus/finalizzazione post-commit | **PASS** (DB/Redis disposable) | Test esistenti e nuovi verdi; nessun effetto bus/Telegram/playbook su rollback |
| OCSF/compatibilita' legacy | **PASS** (test unit/integration) | Evento OCSF legacy 1001 senza `event_id` ora conservato con UUID string; compat malformati invariata |
| Visualizzazione Frontend | **BLOCKED / non verificata** | Fuori ownership; Chrome assente; nessuna modifica UI |
| OSINT provider reali | **BLOCKED** | Credenziali/quota assenti; nessuna chiamata live |
| Remediation runtime apply/rollback | **BLOCKED** | Nessun host isolato autorizzato; nessun mock usato come host |
| Corpus anti-FP / precision-recall | **BLOCKED** | Corpus operativo etichettato/autorizzato assente; nessun ground truth sintetico |
| Prestazioni end-to-end, soak, scala multi-worker | **NOT STARTED** | Nessuna finestra dedicata verificabile; microbenchmark non eseguito |

### 14.4 Limiti

Le prove mutative usano esclusivamente PostgreSQL/Redis disposable WSL su porte locali dedicate; lo stack live `127.0.0.1:13000` non e' stato usato per test mutativi. Restano `BLOCKED` provider OSINT reali, remediation su host autorizzati e corpus operativo etichettato; non vengono pubblicati precision/recall/FP rate. Brain/Aegis non sono dichiarati GA ne' vicini alla GA; nessun push, merge, tag o deploy e' stato eseguito in questa sessione.

## 15. Quality gate UEBA, risposte provider malformate, Telegram failure/redaction (2026-12-26)

### 15.1 Perimetro e mappa delle famiglie di alert

Branch `feat/brain`, worktree `.tmp/brain-wt`; base verificata `a928a7f` con working tree pulito. Questa sezione copre solo file Brain di ownership: servizi di detection/OSINT/Telegram e relativi test. Nessuna modifica a frontend, sensori, Kraken, API/schema o migrazioni. La mappa sotto deriva da ispezione statica di codice, YAML e test al commit corrente; non e' stata eseguita una lettura di viste live e non esiste un corpus operativo etichettato.

| Famiglia | File/regole | Sorgenti e campi richiesti | Severita/confidenza | Spiegazione, dedup/correlazione, test |
|---|---|---|---|---|
| Regole statiche endpoint | `app/rules/rule_definitions.py` (`AEGIS-S001`..`S022`, 22 regole dichiarate) + `HeuristicEngine` | Evento endpoint normalizzato; campi per regola (`process_name`, `command_line`, path, registry, scheduled task, ecc.) | Severita' e confidenza dichiarate per regola; cumulo con soglie MEDIUM>=25, HIGH>=50, CRITICAL>=100 | `alert_explanation.build_static_explanation` separa facts/inferences/unknowns e rationale; test `test_alert_explanation.py`, `test_false_positive_regressions.py`, `test_approval_gate.py` |
| Sigma | 26 file YAML in `app/rules/sigma/rules/` + `SigmaEngine`/matcher | `logsource` verificato contro `source_type`/event_type; modificatori unsupported escludono la regola | Livello Sigma mappato a severita' interna; evidenza con regola e MITRE | Regole eseguite su eventi SIEM e flussi `aegis/flow`; test `test_siem_pipeline.py`, `test_network_coverage.py`, suite completa |
| Correlazione | 10 file YAML in `app/rules/correlation/` | Finestre/threshold su eventi normalizzati; `source_event_ids` nell'evidenza | Severita' della regola; stato in Redis con TTL finestra | `correlation.py` carica ogni documento fail-soft; port-sweep flow esclude loopback; test `test_false_positive_gates.py`, `test_siem_reliability.py` |
| Flow detection | `flow_detections.py` + `detection_quality.py` | `NETWORK_FLOW`: endpoint, protocollo, porta, DNS, byte/packet, qualita' sensore | Severita' Sigma/correlazione; dati degradati/parziali non promossi | Gate condivisi loopback/zero-byte/chiuso/troncato/quality/sampling/drop/missing-endpoints; cooldown con release su rollback; test `test_false_positive_gates.py` |
| UEBA | `ueba.py` | `PROCESS_CREATED` (`new_process`), login (`unusual_login_hour`), flussi DNS/TCP (`dns_rate`/`tcp_rate`) | `medium`/`low` da baseline e qualita' identita'; confidenza esplicita | Baseline Redis con MAD/scale floor, cooldown; identita' degradata declassata; `build_ueba_explanation`; test `test_ueba.py`, `test_false_positive_gates.py` |
| Anomalie risorse CPU/RAM | `anomaly_engine.py` | Serie storiche host/processo; valori non finiti rifiutati | Picco attribuito a processo reale mantiene severita'; picco host-wide LOW non corroborato | Cali ignorati, baseline costante senza alert, storia avvelenata filtrata; test `test_false_positive_gates.py` |
| SentinelX | `sentinelx.py` + `osint_service.py`; regole `SX-IP-*`/`SX-DOMAIN-*` | IP/dominio da evidenza alert o flusso; VirusTotal e AbuseIPDB autorevoli, Shodan/DNS solo contesto | Severita' da regola; confidenza 0..100; `unknown` se copertura incompleta | Provenance/coverage/freshness/degraded/conflicts; cache e cooldown con release; proposte policy solo draft; test `test_sentinelx.py`, `test_sentinelx_osint_provenance.py`, `test_sentinelx_provider_health.py` |
| SIEM/file-event | `siem_pipeline.py`, `file_event_service.py`, regole deception | Log SIEM esterni, eventi file/FIM; YARA/dnsmasq dipendenze native | Severita' regola/file; esito file non verificato senza contenuto | Dedup/rollback consumer coperti nel blocco precedente; 4 test YARA e 4 dnsmasq restano skipped in Python 3.15; test `test_siem_reliability.py`, suite completa |

Riconciliazione dei casi indicati dal piano Aegis:

- **TCP-rate/CPU-RAM ripetute**: le anomalie di rate UEBA usano baseline statistiche e i gate escludono loopback, zero-byte, flussi chiusi senza payload, troncati, campionati/degradati e ora anche flussi senza endpoint; le anomalie risorse ignorano cali, valori non finiti e baseline senza dispersione, declassano i picchi host-wide a LOW non corroborato e mantengono il picco attribuito a un processo reale. Sono prove di regressione sintetiche, non una misura di precisione su traffico operativo.
- **Port-sweep su loopback**: la regola di correlazione flow esclude il traffico loopback, mentre un flusso esterno continua a generare il match; il test copre IPv4/IPv6/localhost/mapped IPv6. Non sono stati ispezionati contatori live di porta.
- **Sensori degraded e perdita eventi**: quality/sampling/drop/truncation impediscono la promozione ad alert ma non nascondono la telemetria grezza; il blocco consumer/dedup/rollback precedente resta l'evidenza per la perdita eventi e non e' stato riscritto in questa sessione. Nessuna misura live di perdita eventi e' stata eseguita qui.

### 15.2 Fixture negative deterministiche

| Fixture/test | Cosa prova | Cosa non prova |
|---|---|---|
| `test_false_positive_gates.py`: loopback (`127.0.0.1`, `::1`, `localhost`, `::ffff:127.0.0.1`), port-sweep flow | Il gate e la regola flow escludono il loopback; un flusso esterno resta positivo | Nessuna stima di FP/precision su rete reale |
| Stessi test: zero-byte, stato chiuso senza payload, troncato, quality degraded, sampling, drop_reason, endpoint mancanti | Le condizioni di telemetria assente/degradata non promuovono alert; ora il gate UEBA e quello flow concordano su `missing_endpoints` | Non prova che il sensore reale invii o preservi tutti i campi; non sostituisce un corpus |
| `test_sentinelx_osint_provenance.py`: provider assente/non configurato, 429, timeout, risposta 200 malformata (non-dict, contatori stringa/negativi/bool, score fuori range, Shodan vuoto), cache stale, conflitto tra fonti | Errori e malformazioni restano espliciti (`error`/`malformed_response`), non diventano `known`/`ok`, il TTL scende a 60 s, la chiamata e' singola senza retry e il token non compare nei risultati | Non prova chiamate reali ai provider ne' quota/rate limit del servizio esterno; i payload sono simulati offline |
| `test_telegram_notifier.py`: `_send` fallito con 500/429 o eccezione/timeout, invio resolve fallito, redazione token in detect/errori | Un fallimento non consuma cooldown/dedup e il messaggio successivo viene ritentato; il successo confermato applica il dedup; il token non appare nei log/errori | Non prova la consegna reale a Telegram, il rate limit del Bot API o il test-send con token reale |
| Test lifecycle esistenti (`test_alert_resolve_truth.py`, `test_remediation_truth.py`, `test_approval_gate.py`) | ACK non equivale a remediation verificata; la chiusura alert resta bloccata senza esito verificato; errori/rollback non producono stato positivo | Nessun apply/rollback su host reale autorizzato; nessun mock e' usato come prova host |

### 15.3 Modifiche implementate

1. **Gate UEBA endpoint mancanti** (`app/services/detection_quality.py`): `ueba_flow_skip_reason` restituisce `missing_endpoints` quando mancano entrambi gli endpoint, allineandosi a `flow_detection_skip_reason`. Regressioni in `tests/test_false_positive_gates.py` per assenza endpoint (negativo) e flusso esterno con un endpoint valido (positivo), oltre al burst UEBA che non deve generare `tcp_rate`.
2. **Validazione risposte OSINT/SentinelX** (`app/services/osint_service.py`, `app/services/sentinelx.py`): i lookup HTTP 200 verificano la forma dei payload (dizionari, contatori VirusTotal interi non negativi, `abuseConfidenceScore` numerico finito 0..100, contesto Shodan non vuoto) e restituiscono `{"error":"malformed_response"}`; `source_status`/`usable_provider_data` non considerano usabili i payload malformati, con cache breve 60 s. `evaluate_ip_report`/`evaluate_domain_report` validano i payload anche se arrivano da cache/input diretto, marcano il provider `malformed_response` nella provenance e non producono mai `known` da dati malformati o parziali. Test offline in `tests/test_sentinelx_osint_provenance.py` per lookup, provenance, TTL, timeout, 429 e controlli positivi.
3. **Telegram cooldown/dedup e redazione** (`app/services/telegram_notifier.py`): `notify_alert` e `notify_alert_resolved` registrano cooldown/dedup solo dopo un invio confermato (`_send` ritorna `None`); un errore HTTP o un'eccezione viene loggato come failure senza token e il messaggio successivo viene ritentato. `detect_chats`, i loop comandi/heartbeat e i catch fail-soft usano la redazione del token. Test offline in `tests/test_telegram_notifier.py` per failure/exception/retry, dedup dopo successo, resolve e token rosso in detect.
4. **Documentazione**: questa sezione, `docs/SENTINELX_OSINT.md` (contratto `malformed_response` e cache breve) e `docs/PLAN_5.0/STATUS.md` aggiornati in append-only; nessuna modifica a Frontend o altri componenti.

### 15.4 Evidenze eseguite

Ambiente: Windows/Git Bash, worktree `.tmp/brain-wt`, Python 3.15.2, pytest 9.2.0, PostgreSQL 19.0 e Redis 7.0.15 disposable WSL su porte locali 25435/26382 (DB `aegis_test`), `REQUIRE_INTEGRATION=1`, stack live `127.0.0.1:13000` non usato.

- Suite mirata 17 file (detection/FP, SentinelX/OSINT, Telegram, lifecycle/remediation/approval, explanation, UEBA): **207 passed, 20 warnings in 11.31s**, exit code 0; raw `docs/benchmarks/5.0/raw/brain-detection-sentinelx-telegram-targeted-2026-12-26.txt`.
- Suite completa: **1287 passed, 8 skipped, 24 warnings in 135.32s (0:02:15)**, exit code 0; raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26-detection-sentinelx-telegram.txt`.
- Skipped dichiarati: 4 test YARA (`yara-python` assente in Python 3.15/Windows) e 4 test dnsmasq (binario assente in WSL); restano skipped, non PASS.
- `ruff check` sui 7 file sorgente/test modificati: `All checks passed!`, exit code 0; `git diff --check` exit code 0.
- Nessun benchmark, soak o prova su host/stack live eseguito in questa sessione.

### 15.5 Esito per gate (aggiornamento)

| Gate | Esito | Motivo |
|---|---|---|
| Detection e regressioni anti-FP (test) | **PASS** (test) / **BLOCKED** (FP/precision/recall) | Suite e fixture verdi; corpus operativo etichettato assente, nessun claim statistico |
| SentinelX/OSINT offline | **PASS** (test offline) / **BLOCKED** (provider reali) | Errori, timeout, 429, malformati, cache stale, conflitti e controlli positivi coperti; credenziali/quota reali assenti |
| Telegram offline | **PASS** (test offline) / **BLOCKED** (consegna reale) | Configurazione, threshold, failure/retry, dedup e redazione token testati con `_send` fake; nessun token reale |
| Lifecycle resolve/remediation | **PASS** (test) / **BLOCKED** (host reale) | ACK non verificato e chiusura bloccata testati; apply/rollback reale senza target disposable autorizzato |
| Prestazioni end-to-end, soak, scala multi-worker | **NOT STARTED** | Nessuna finestra isolata dimostrabile; nessun microbenchmark o soak eseguito |

### 15.6 Limiti e handoff

Le prove sono deterministiche e offline per provider/Telegram; DB/Redis sono disposable locali. Non sono state eseguite chiamate OSINT reali, consegne Telegram reali, prove browser Frontend, ne' apply/rollback su host. Restano `BLOCKED` corpus operativo etichettato, provider reali, host disposable autorizzato e finestra prestazioni/soak. Brain/Aegis non sono dichiarati GA ne' vicini alla GA; nessun push, merge, tag o deploy e' stato eseguito.

## 16. Lavoro Brain 2026-12-27: S014 lab FP, last-event agente, C5 sensor mode, misure

### 16.1 Perimetro e base

Branch `feat/brain`, worktree `.tmp/brain-wt`, base `4e4271992fd698850cbf919215d8f9ca68098dfe`; modifiche solo Brain (`aegis-brain/app/**`, `aegis-brain/tests/**`) e documentazione/raw Brain. Nessuna modifica a Frontend, Network, Kraken, Packaging, `dev` o `main`; nessuna migrazione o cambio schema DB.

### 16.2 Modifiche

1. **Falso positivo S014 su corpus lab-v1** (`app/rules/rule_definitions.py`): `rule_network_beacon` riusa il controllo path standard dei LOLBin; i client di rete (`curl`, `wget`, ecc.) in path standard non generano piu' alert se non c'e' un argomento abusivo (download su file/piping verso shell), mentre restano coperti LOLBin fuori path standard e client con marker abusivi. Test: `tests/test_false_positive_gates.py` (`test_network_client_in_standard_path_is_not_a_beacon_fp`, `test_network_client_abuse_still_triggers_beacon`), verificati FAIL-before/PASS-after. Raw post-fix del CLI canonico AP-127: `docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}-2026-12-27.json`, tutti exit 0 con TP=120/FP=0/FN=0/TN=120 su lab-v1 sintetico (`production_claim=false`). Nessuna stima operativa di precision/recall.
2. **`last_event_at`/`last_event_type` additivi** (`app/services/agent_activity.py`, `app/api/schemas/common.py`, `app/api/v1/telemetry.py`, `app/services/telemetry_service.py`, `app/services/redis_consumer.py`): aggiornamento post-commit in report singolo (entrambi i rami di commit), batch metrico e consumer Redis; Redis usa hash per agente con Lua atomico che avanza solo se il timestamp ISO UTC e' >= corrente (eventi vecchi/duplicati non regrediscono). Se Redis non e' disponibile o la chiave manca, la lettura fallback su `max(Telemetry.timestamp)` per quell'agente con `last_event_type=None`; agente senza eventi -> campi `None`. Nessun lock sulla riga Agent per evento.
3. **C5 `sensor_mode` e bound capabilities** (`agent_activity.normalize_capabilities`, heartbeat/report/batch): set chiuso `ebpf|fallback|etw|none`, normalizzazione minuscola e rimozione di valori invalidi (mai salvati come healthy); heartbeat accetta anche `sensor_mode` top-level se capabilities non lo porta; capabilities >8192 B diventano `{"truncated": true, "note": "oversize>8192B"}`. I campi 25/50 (`processes_total` ecc.) restano una proposta non approvata e non sono stati implementati.
4. **Bug filtro `site` su `/telemetry/agents`**: il filtro del sito ora e' applicato prima di `limit` (prima un agente di altro sito piu' recente poteva svuotare la pagina).
5. **Test**: `tests/test_agent_activity.py` (unit: set C5, invalid, top-level, bound, Lua compare-and-set, best-effort) e `tests/integration/test_agent_last_event.py` (heartbeat C5/oversize, last event via report/batch/evento vecchio, fallback Redis down su DB reale, filtro site+limit).

### 16.3 Evidenze eseguite

Ambiente: Windows 11 (MSI), Python 3.15.2, pytest 9.2.0; Docker disposable `brain-gate-pg-20261227` (`postgres:16-alpine`, porta `127.0.0.1:25436`) e `brain-gate-redis-20261227` (`redis:7-alpine`, porta `127.0.0.1:26383`), rimossi a fine prova; Brain locale disposable su `127.0.0.1:28091` con lo stesso DB/Redis, fermato a fine prova. Stack live `127.0.0.1:13000` non usato.

- Suite mirata 8 file (agent activity, FP gates, hardening, honeytoken registry, event pipeline, integrazione last-event/telemetry/consumer reliability): **121 passed, 20 warnings in 8.63s**, exit 0; raw `docs/benchmarks/5.0/raw/brain-targeted-2026-12-27.txt`.
- Suite completa Brain: **1302 passed, 8 skipped, 24 warnings in 151.48s (0:02:31)**, exit 0; raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-27.txt`. Skipped dichiarati: 4 test YARA (`yara-python` assente in Python 3.15/Windows) e 4 dnsmasq (binario assente in WSL).
- Microbenchmark puro spiegazione alert: raw `docs/benchmarks/5.0/raw/bench-alert-explanation.json` e note ambiente/comando `bench-alert-explanation-2026-12-27.txt`; 20.000 alert/campione, 7 ripetizioni, ordine alternato. Mediane per alert: senza explanation 0.00581 ms wall / 586 B / 1.40 KiB trattenuti; con explanation 0.03189 ms wall / 2942 B / 7.55 KiB trattenuti. Misura solo `build_evidence + build_static_explanation + json.dumps` su alert sintetico, non throughput dell'intero stack.
- Short soak HTTP su stack disposable: `scripts/pilot_soak.py --agents 2 --duration 15` -> 16 heartbeat, 16 report, 16 accepted, 0 duplicate, 0 errori, 0 eventi persi (`SOAK PASS`, 17s reali); raw `docs/benchmarks/5.0/raw/brain-soak-pilot-2026-12-27.txt`. E' uno smoke breve su singolo host, non lo soak multi-giorno/multi-host.
- Breve benchmark HTTP ingest su stack disposable: `scripts/bench_ingest.py --events 300 --concurrency 10 --batch-size 5 --path /api/v1/telemetry/report/batch` -> 300/300 accettati in 0.967 s, 310.33 eventi/s, 60 richieste 200, p50 108.8 ms, p95 423.0 ms, p99 439.0 ms; raw `docs/benchmarks/5.0/raw/brain-bench-ingest-2026-12-27.json`. Misura singolo host Windows/disposable, non il gate 100x5000 ne' multi-worker.
- `ruff check` sugli 8 file sorgente/test modificati: `All checks passed!`, exit 0; `git diff --check` exit 0.

### 16.4 Esito per gate (aggiornamento)

| Gate | Esito | Motivo |
|---|---|---|
| Robustezza/spiegabilita' alert | **PASS** (test) / microbenchmark misurato | Test verdi; costo spiegazione misurato solo in-process su alert sintetico |
| Falsi positivi lab-v1 | **PASS lab-only** / **BLOCKED** claim operativo | 120/0/0 per split sul corpus sintetico; nessun corpus operativo etichettato/autorizzato |
| C5 `sensor_mode` set chiuso e bound capabilities | **PASS** (unit + integrazione DB/Redis disposable) | Normalizzazione e troncamento verificati; campi 25/50 restano non approvati |
| `last_event_at`/`last_event_type` | **PASS** (integrazione DB/Redis disposable) | Post-commit, monotono, fallback DB con type null, site+limit corretto; UI Frontend non verificata |
| Prestazioni/soak | **MISURATO in perimetro limitato** / **BLOCKED** gate pieno | Microbenchmark puro + short soak/bench singolo host disposable; restano 7 giorni, 100x5000 e multi-worker |
| Corpus operativo, provider OSINT reali, remediation host, browser | **BLOCKED** | Fuori disponibilita'/ownership; nessuna prova dichiarata |

### 16.5 Limiti e handoff

Nessuna dichiarazione GA; restano aperti corpus operativo etichettato/autorizzato, provider OSINT/Telegram reali, remediation su host autorizzato, visualizzazione Frontend dei nuovi campi (handoff descritto in `docs/benchmarks/5.0/brain-ember-integration-response.md`, nessuna modifica UI) e soak multi-giorno. I raw lab-v1 sono sintetici e non fondano claim di produzione.

## 17. Audit compatibilita' agenti, rollout e rollback (2026-12-27)

Base verificata: `2a98e9cc1bd966558e43f276f9962b9c6ac121a7`; commit di questo audit: `bff7953` (fix/regressioni last-event e bound) e `b9a1baa` (fixture S014/S012). Nessun commit precedente riscritto o annullato; nessuna modifica a frontend, sensori/agent, Kraken, Packaging, `dev` o `main`.

### 17.1 Esito audit compatibilita'

| Area | Verifica | Esito |
|---|---|---|
| Heartbeat/report legacy | Payload minimi senza `capabilities` o campi nuovi accettati; capabilities gia' salvate non cancellate; mappa legacy (incluse chiavi Go) preservata chiave/chiave, senza `sensor_mode` di default; rimosso solo `sensor_mode` invalido | **PASS** (unit + integrazione DB/Redis disposable) |
| Campi nuovi additivi | `last_event_at`/`last_event_type` nullable e ignorabili da client vecchi; nessun campo obbligatorio nuovo, nessuna migrazione o backfill DB | **PASS** |
| Redis/DB fallback | Chiave Redis `aegis:agent_last_event:<agent_id>` (hash `at`/`type`), Lua non regressivo; read/write con timeout 2 s; errore Redis non fallisce report/ingest/lista; fallback DB `max(Telemetry.timestamp)` con `last_event_type=None`; agente senza eventi `None`/`None` | **PASS** (integrazione con Redis write failure e DB) |
| Duplicati/out-of-order | Evento duplicato per `event_id` non aggiorna last-event; timestamp piu' vecchio non regredisce; a parita' di timestamp nel batch vince l'ultimo campione, allineato al Lua `>=` e all'ingest singolo | **PASS** |
| Limite payload | `capabilities` >8192 B diventa `{"truncated": true, "note": "oversize>8192B"}` su heartbeat, report e batch; report/batch passano prima da `sanitize_event` (stringhe redatte/troncate a 4096) e il test usa piu' campi per superare il limite | **PASS** |
| C5 `sensor_mode` | Set chiuso `ebpf`, `fallback`, `etw`, `none`, normalizzato minuscolo; accettato anche top-level heartbeat; invalido rimosso senza alterare il resto della mappa | **PASS** |

Non sono emersi cambi silenziosi di requisiti o semantiche pubbliche rispetto a `2a98e9c`. Il fix del batch (`>=`) elimina una divergenza interna rispetto all'ingest singolo; non cambia lo schema pubblico.

### 17.2 Piano rollout (proposta, non eseguito)

1. Rilasciare Brain con `bff7953`; nessuna migrazione DB, nessun backfill, nessun prerequisito Redis (chiave creata al primo evento).
2. Lasciare gli agenti esistenti invariati: heartbeat/report legacy restano accettati; verificare dopo il deploy `/api/v1/telemetry/agents` con campi nuovi `null` per agenti senza eventi o Redis, e popolati dopo un evento accettato.
3. Trattare `last_event_at`/`last_event_type` come informativi: `null` = sconosciuto, non "healthy"; lo stato operativo resta `last_seen`/`status`. UI/Ember leggono i campi additivi senza dipendere da 25/50.
4. Proporre l'aggiornamento contrattuale condiviso (sotto); applicarlo solo dopo sign-off dell'owner del contratto. C5/25/50 non fanno parte di questo rollout: i campi 25/50 restano non approvati e non implementati.

### 17.3 Piano rollback (proposta, non eseguito)

- Revertire `bff7953`: i campi additivi spariscono e tornano le semantiche precedenti; non esiste schema DB da ripristinare e gli agenti vecchi/UI non sono impattati.
- Le chiavi Redis `aegis:agent_last_event:*` sono effimere: possono restare (la versione precedente non le legge) oppure essere rimosse dall'operatore con `SCAN` sul prefisso e `UNLINK`/`DEL`; nessuna azione automatica eseguita.
- Revertire `b9a1baa` ha impatto solo su fixture/test S014/S012; nessun effetto runtime.

### 17.4 Proposta contrattuale condivisa (non applicata)

`docs/API_CONTRACTS_5.0.md` e `docs/PLAN_5.0/CONTRACTS.md` non sono modificati (documenti condivisi, owner separati). Proposta additiva per `GET /api/v1/telemetry/agents`: `AgentResponse` include `last_event_at` (ISO-8601 UTC o `null`) e `last_event_type` (stringa o `null`); `null` significa non osservato/sconosciuto. Heartbeat accetta `capabilities.sensor_mode` opzionale nel set C5; payload capabilities oltre 8192 B restituisce il marker di troncamento senza errore. Nessun campo nuovo obbligatorio, nessuna modifica a event schema v2/C2. Da approvare con sign-off WS-A/WS-U/contratto prima di aggiornare i documenti condivisi.

### 17.5 Fixture anti-FP e misure

Fixture riproducibile `aegis-brain/tests/fixtures/s014_network_client_cases.json` (5 casi: client di rete in path standard benigni in validation/training lab-v1, piu' casi sintetici marcati `lab_only=true`, `production_claim=false`). Motivazione S014/S012: nelle righe lab-v1 i client standard `curl`/`wget` senza argomenti abusivi generavano falsi positivi; la fixture fissa i casi e il test verifica `S014`/`S012` senza modificare altre regole. Misura lab-only pre/post sui raw `docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}-2026-12-27.json`: ogni split TP=120, FP=0, FN=0, TN=120 (pre-fix 6 FP totali sui raw lab-v1). Il corpus e' sintetico/lab-only e **non autorizza** claim di precision/recall di produzione; il corpus operativo etichettato resta assente.

### 17.6 Evidenze test (Docker disposable)

- Python 3.15.3 (`aegis-w3-aegis-brain:latest`) con Postgres 16/Redis 7 disposable (`brain-audit-pg-20261227`, `brain-audit-redis-20261227`): `tests/integration/test_agent_last_event.py` **9 passed**; suite mirata 7 file (`test_agent_activity`, `test_false_positive_gates`, `test_hardening`, `test_honeytoken_registry`, `test_event_pipeline`, `test_agent_last_event`, `test_telemetry`) **118 passed**; suite completa **1315 passed, 4 skipped** (solo YARA su 3.15; raw `raw/brain-full-suite-2026-12-27-audit.txt`).
- dnsmasq reale nel container Brain (`/usr/sbin/dnsmasq`): `tests/test_policy_dnsmasq.py` **2 passed**; `tests/test_policy_api.py` + `tests/test_policy_validation.py` **17 passed**; nessuno skip dnsmasq.
- YARA in `python:3.12-slim` disposable con `requirements.txt` e `yara-python 4.5.4`: `tests/test_fim_yara.py` + `tests/test_yara_feed.py` **17 passed**; su Python 3.15 la wheel YARA non esiste e il motore resta fail-soft con skip dichiarato.
- `ruff check` sui file Python modificati -> exit 0; `git diff --check` -> exit 0.
- OSINT/Telegram: nessuna modifica in questo audit; copertura offline esistente (timeout/429/redazione/fallback/400 plain-text) gia' verde nella suite completa. Credenziali/quota reali restano assenti; nessuna chiamata esterna o remediation su host.

## 18. Dev detection profile, robust anomaly baseline and UEBA learning fixes (2026-12-27)

Ambito: solo `aegis-brain/app/services/**`, `aegis-brain/app/rules/heuristic_engine.py`, test/fixture Brain e documenti Brain. Nessuna modifica a frontend, agent/sensori, Network, Kraken, API/event schema, migrazioni o `docs/PLAN_5.0/CONTRACTS.md`/`docs/API_CONTRACTS_5.0.md`. Commit codice: `cd4609b` (anomaly/UEBA baseline) e `bb0bc1f` (profilo dev, integrazione, fixture, harness).

### 18.1 Comportamento implementato

- **Profilo dev opt-in e auditabile** (`app/services/detection_profile.py`): solo marker esplicito in `Agent.capabilities` (`{"detection_profile": "dev"}`), validato come closed-set; un valore invalido viene rimosso dalla normalizzazione capabilities, non attiva il profilo e non e' una whitelist di nomi processo. La transizione `standard`/`dev` viene registrata in `AuditLog` con azione `detection_profile_changed` tramite `_audit_profile_transition` (telemetria single/report e redis consumer).
- Il profilo conserva telemetria grezza, alert e spiegazione; abbassa di un solo livello SOLO detection context-sensitive (regole statiche `AEGIS-S002/S004/S009/S012/S014` quando tutte le regole scattate sono in questo insieme; UEBA `new_process`/`dns_rate`/`tcp_rate`; anomaly host-wide con attribuzione assente; behavioral tag/host anomaly). Le regole fattuali (payload encoded, attack tool, log deletion, canary, ecc.) non cambiano severita'. Ogni alert sotto profilo porta `detection_profile="dev"` e `profile_adjustment` (severita' originale, applicato/no, motivo); non viene mai trasformato in "nessun evento".
- **Nessuna remediation automatica sotto profilo dev**: `HeuristicEngine.analyze(..., detection_profile=...)` azzera `auto_remediation` (custom rule continua ad allertare e imposta `auto_remediation_blocked_by_profile`); il redis consumer non esegue auto-remediation; `_finalize_created_alerts` salta i playbook per alert marcati `detection_profile=dev` e logga il blocco. Il marker `auto_remediation_blocked_by_profile` e' aggiunto agli alert custom/static.
- **Anomaly engine robusto** (`anomaly_engine.py`): mediana/MAD con scala `1.4826*MAD`; fallback std solo se MAD=0 e std>0; baseline costante fallisce chiusa (`no_dispersion`); warm-up esplicito (`insufficient` con meno di `min_samples`), niente normalita' inventata. Chiave contestuale opzionale `anomaly:{agent}:{metric}:ctx:{sha256(host|role|source|process)[:16]}` (base key invariata se il contesto e' vuoto; telemetria single/report usa `source=telemetry_report` o `telemetry_batch`, ruolo da capabilities/agent_type non-unified, processo dominante non pseudo-processo); chiavi separate per streak e ultimo timestamp. Aging (`max_age_s=3600`), gap (`max_gap_s=900`) e out-of-order (tolleranza 1 ms per timestamp uguali con bump 1e-6) non riscrivono la baseline; dati non finiti/malformati vengono ignorati. Un outlier rilevato non viene appreso nella history. Persistenza su campioni consecutivi: un singolo picco e' sempre MEDIUM; HIGH richiede z > `1.5*threshold`, persistenza >= 2 e soglia assoluta (cpu 85, ram 90); mai CRITICAL da un singolo picco.
- **Spiegazione anomaly**: `build_anomaly_explanation` espone facts di baseline robusta (`median`/`mad`/`scale`/`scale_source`), soglia assoluta, persistenza, sampling status, contributors, inferences (gate di severita', eventuale aggiustamento profilo) e unknowns (`independent_confirmation`); gli alert di telemetria includono baseline/contributors/inferences/unknowns.
- **UEBA** (`ueba.py`): un'ora di login anomala non viene incrementata nell'istogramma (ne' durante il cooldown); un bucket rate chiuso con `flagged=1` non viene appreso nella history; resto del comportamento cold-start/cooldown/MAD invariato.
- **Fixture sintetiche** (`tests/fixtures/dev_workload_cases.json`): `lab_only=true`, `production_claim=false`; casi processo benigni/sospetti (IDE/node/cmd, updater firmato, encoded PowerShell, wget temp), metrici (picco temporaneo, persistente, calo RAM, cold start) e flow DNS/loopback. Non sono campioni operativi e non autorizzano precision/recall di produzione.

### 18.2 Test e verifiche (commit `bb0bc1f`)

Ambiente: container Linux Brain `aegis-w3-aegis-brain:latest` (Python 3.15.3) con Postgres 16-alpine e Redis 7-alpine disposable (`brain-dev-verify-20261227-pg`, `brain-dev-verify-20261227-redis`, rete `brain-dev-verify-20261227-net`), `REQUIRE_INTEGRATION=1`, `TEST_DATABASE_URL`/`DATABASE_URL` e `REDIS_URL`/`AEGIS_TEST_REDIS_URL` verso i container disposable; stack live `127.0.0.1:13000` non modificato.

| Prova | Exit code | Esito |
|---|---:|---|
| Suite completa `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest tests -q -p no:cacheprovider --no-cov -rs` | 0 | **1331 passed, 4 skipped** (solo 4 test YARA su Python 3.15; raw `raw/brain-dev-profile-full-suite-2026-12-27.txt`, 75.02 s) |
| Suite mirata container: `test_dev_workload_profile.py`, `test_ueba.py`, `test_false_positive_gates.py`, `test_telemetry.py`, `integration/test_alert_explanation_compat.py`, `test_event_pipeline.py` | 0 | **85 passed** al primo giro; dopo l'aggiunta del test audit il file nuovo da solo e' **13 passed** (locale) e la suite completa sopra include 1331 passed |
| Integrazione mirata `tests/integration/test_alert_finalization_reliability.py` | 0 | **12 passed** |
| `python -m ruff check` sui file modificati/nuovi | 0 | All checks passed |
| `git diff --check` | 0 | nessun errore di whitespace |
| Harness costo `scripts/bench_detection_cost.py` baseline `556de7c` vs `bb0bc1f`, stesso Python/host, 1000 eventi anomaly, 2000 UEBA, 3000 regole statiche | 0 | raw `raw/brain-dev-profile-cost-baseline-2026-12-27.json` e `raw/brain-dev-profile-cost-current-2026-12-27.json` |

Misure costo in-process (stub Redis in memoria; non includono RTT Redis/Postgres, non sono un test di capacita' di produzione):

| Componente | Baseline `556de7c` | Corrente `bb0bc1f` | Nota |
|---|---|---|---|
| Anomaly | 0.3438 ms CPU/event, p50 324.95 us, p95 639.4 us, 10 alert/1000 | 0.7812 ms CPU/event, p50 699.25 us, p95 1432.1 us, 10 alert/1000 | +~0.437 ms CPU/event, overhead statistiche robuste/contesto/persistenza |
| UEBA | 0.1016 ms CPU/event, p50 81.55 us, p95 200.8 us, 0 alert/2000 | 0.0547 ms CPU/event, p50 55.0 us, p95 72.4 us, 0 alert/2000 | stesso workload fake client; differenza misurata, non generalizzare |
| Regole statiche | 0.0156 ms CPU/event, p95 24.1 us | 0.0208 ms CPU/event, p95 31.5 us | 4 funzioni su evento IDE benigno |
| Memoria | tracemalloc peak 0.248 MiB | 0.267 MiB | +~0.019 MiB peak nel processo del harness |
| Volume | 7000 eventi | 7000 eventi | stesso volume; alert anomaly/UEBA invariati nel fixture |

Non esiste un target di capacita' definito nel piano per questo harness: i dati sono pubblicati come delta misurato, non come PASS di capacita'.

### 18.3 Rollout e rollback

1. **Opt-in**: impostare esplicitamente `capabilities.detection_profile="dev"` sugli agenti workstation di sviluppo autorizzati (heartbeat/telemetry esistenti; nessun campo nuovo obbligatorio). Gli altri agenti restano `standard`. **Superato dalla sez. 19.1:** dal commit `6b3d2f6` il marker client non e' autorevole e viene scartato; l'opt-in avviene solo via API admin su `Agent.meta`.
2. **Osservabilita'**: verificare alert con `evidence.detection_profile=dev` e `profile_adjustment`, e `AuditLog` con `detection_profile_changed`; la telemetria grezza e gli alert non vengono soppressi.
3. **Rollback**: rimuovere il marker `detection_profile` dalle capabilities dell'agente; il profilo torna `standard` al primo evento e la transizione viene auditata. Il codice puo' essere revertito ai commit `cd4609b`/`bb0bc1f` senza migrazioni; le chiavi Redis contestuali `anomaly:*:ctx:*`, `anomaly:streak:*`, `anomaly:last:*` sono effimere e la versione precedente le ignora (eventuale rimozione operatore con SCAN/DEL delle sole chiavi `anomaly:*` del nuovo prefisso).
4. **Contratti**: nessuna modifica ad API/event schema/UI o contratti condivisi in questa sezione; la lettura additiva del profilo approvata il 2026-12-27 e' descritta nella sez. 21 e nei documenti Brain, senza modificare i contratti condivisi. La UI resta di Frontend.

### 18.4 Limiti e cose non provate

- Le fixture e il corpus lab sono sintetici (`lab_only=true`, `production_claim=false`): **non** misurano FP rate, precision o recall di produzione; il corpus operativo etichettato autorizzato resta assente (`BLOCKED` per claim commerciali).
- Gli alert live sulla porta 13000 non sono stati ispezionati in modo autenticato (nessuna credenziale disponibile; nessuna richiesta mutativa); la riduzione di alert su traffico reale non e' misurata.
- Al momento della sez. 18 il profilo dev non era esposto in UI/API; dal 2026-12-27 e' leggibile via `GET /api/v1/telemetry/agents` (campo additivo `detection_profile`, sez. 21), mentre la resa UI resta fuori ownership Brain. Non e' stato provato su un host di sviluppo reale con agente Windows/Linux; la verifica e' su test e container disposable.
- Il test YARA nativo resta skipped su Python 3.15 (4 skip dichiarati); nessun claim GA Brain/Aegis.
- Il harness costo misura solo CPU/memoria/latenza in-process con stub Redis; non prova throughput multi-worker, latenza DB/Redis, ne' budget di capacita'.


## 19. Verifica P1/P2/P3 Brain 5.0 — 2026-12-27

Questa sezione riconcilia il piano 5.0 con il codice e le prove al
2026-12-27. Base verificata: branch `feat/brain`, upstream
`origin/feat/brain` a `31a346a`, commit locali `6b3d2f6`, `e6bc46f`,
`9684cc8`, `8af59c1`.

**Nota di riconciliazione.** La sezione 18 descrive lo stato storico al
commit `bb0bc1f`, in cui `capabilities.detection_profile="dev"` era un
opt-in dichiarato dal client. Dal commit `6b3d2f6` quel comportamento e'
stato rimosso: un agente non puo' auto-autorizzarsi `dev`. La sezione 18
resta evidenza storica e non e' il contratto corrente.

### 19.1 P1 — profilo di detection autorizzato lato server

Codice: `aegis-brain/app/services/detection_profile.py`,
`aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/services/telemetry_service.py`,
`aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/services/agent_activity.py`
(commit `6b3d2f6`).

Comportamento verificato:
- default `standard`; la fonte attiva e' solo `Agent.meta["detection_profile"]`
  con `profile="dev"` e `authorized_by` non vuoto; metadati mancanti,
  malformati o non autorizzati falliscono chiusi su `standard`;
- `profile_from_agent(agent, data)` ignora deliberatamente i dati client;
  il marker `detection_profile` viene rimosso dalle capabilities memorizzate
  in heartbeat, report singolo, report batch e consumer Redis;
- solo un utente con permesso `manage` (admin) puo' chiamare
  `PUT /api/v1/telemetry/agents/{agent_id}/detection-profile` (body
  `{"profile": "standard"|"dev", "reason": "..."}`) o
  `DELETE /api/v1/telemetry/agents/{agent_id}/detection-profile?reason=...`;
  risposta con `agent_id`, `profile`, `authorized_by`, `user_id`, `reason`,
  `updated_at`, `previous_profile`;
- dal 2026-12-27 `GET /api/v1/telemetry/agents` espone in ogni `AgentResponse`
  il campo additivo `detection_profile` (`profile`, `authorized_by`,
  `user_id`, `reason`, `updated_at`), leggibile da utenti autenticati con
  lo stesso `get_current_user` della lista, read-only e fail-closed; la
  lettura non scrive audit e non modifica `Agent.meta` (sez. 21);
- tentativi non autorizzati: 403 e audit `detection_profile_change_denied`
  senza cambiare stato; transizioni autorizzate: audit
  `detection_profile_changed` con `from`, `to`, `source="admin_api"`,
  `reason`;
- il profilo dev abbassa di un livello solo detection context-sensitive
  (path, lineage, interprete/LOLBin, anomalia risorsa, rate/first-seen UEBA),
  non sopprime alert, non cambia regole fattuali (payload offuscato, tool di
  attacco, cancellazione log, canary) e disabilita la remediation automatica;
  nessuna allowlist globale di nomi processo.

Test: `aegis-brain/tests/test_dev_workload_profile.py` (autorizzazione
closed-set/fail-closed, downgrade context-sensitive, blocco remediation,
alert fattuali invariati, transizione auditata, marker client non autorevole)
e `aegis-brain/tests/integration/test_detection_profile_auth.py`
(heartbeat/report/batch client non autorizzati, transizione admin e reset,
403 con audit, transizioni audit, lettura `GET /agents` per admin e utente,
401 senza auth, nessuna mutazione meta/audit, reset a `standard`, metadata
malformata fail-closed, marker client ignorato, campi legacy preservati).
Verificati nella suite completa del 2026-12-27: **PASS** (esito aggiornato
con la lettura del profilo nella sez. 21). Non verificato: host di sviluppo reale con agente
Windows/Linux; esiste solo l'API admin di scrittura, nessun endpoint GET
dedicato (handoff UI in `brain-ember-integration-response.md` sez. 7).

### 19.2 P2 — hot path anomaly: profilazione, ottimizzazione e benchmark

Codice: `aegis-brain/app/services/anomaly_engine.py` (commit `e6bc46f`),
harness `aegis-brain/scripts/bench_detection_cost.py` con `--warmup` e
`aegis-brain/scripts/bench_anomaly_integrated.py` (nuovo). Raw preservati in
`docs/benchmarks/5.0/raw/`.

Metodo: stesso runtime Python 3.15.3, stesso harness, warm-up esplicito;
workload sintetico deterministico (`fixture_note`: in-memory, non e'
capacita' ne' misura FP di produzione). In-process: 200 eventi di warm-up,
poi 1000 anomaly, 2000 UEBA, 3000 regole statiche; alert anomaly=10,
UEBA=0, static=3000 in tutti i run; `tracemalloc` peak 0.251–0.293 MiB.
Integrato: Postgres 16 + Redis 7 disposable, database `aegis_bench_test`,
300 eventi misurati + 30 warm-up, db Redis 0, 1 alert row, 300 telemetry
rows, `maxrss` 104.68–105.22 MiB.

In-process (warm-up 200):

| Run | Commit | Anomaly CPU/event | Anomaly p50 / p95 | Alert anomaly |
|---|---|---:|---|---:|
| baseline-556de7c-warmup | `556de7c` | 0.3906 ms | 394.85 / 744.3 us | 10 |
| before-6b3d2f6-warmup | `6b3d2f6` (pre-ottimizzazione) | 1.2812 ms | 1218.3 / 2438.7 us | 10 |
| after-anomaly-opt-warmup | `e6bc46f` | 0.8125 ms | 672.15 / 1705.3 us | 10 |

L'ottimizzazione riduce il costo anomaly pre->post di ~0.47 ms CPU/event
(1.2812 -> 0.8125 ms; p95 2438.7 -> 1705.3 us), ma il costo resta sopra la
baseline `556de7c` (0.3906 ms, p95 744.3 us) per le statistiche robuste, il
contesto e la persistenza aggiunte. UEBA post 0.1016 ms/event (p95 163.7 us),
regole statiche 0.0417 ms/event (p95 69.7 us).

Integrato su Postgres/Redis disposable (300 eventi, 30 warm-up):

| Run | Commit | CPU/event | p50 / p95 | Alert rows |
|---|---|---:|---|---:|
| integrated-baseline | baseline | 4.4197 ms | 6706.01 / 9513.8 us | 1 |
| integrated-before | `6b3d2f6` | 4.1242 ms | 6234.58 / 9244.23 us | 1 |
| integrated-before-r2 | `6b3d2f6` | 5.0925 ms | 7677.67 / 10178.7 us | 1 |
| integrated-after | `e6bc46f` | 4.8739 ms | 7757.64 / 11969.67 us | 1 |
| integrated-after-r2 | `e6bc46f` | 5.1114 ms | 7740.83 / 11033.21 us | 1 |
| integrated-after-r3 | `e6bc46f` | 5.2138 ms | 7940.14 / 11359.5 us | 1 |

I run integrati hanno varianza dell'host che domina il segnale: non si
dichiara uno speedup integrato ne' un PASS di capacita'. Il percorso
Postgres/Redis resta funzionale (persistenza telemetria, alert, stato Redis)
e i test di detection/contesto/audit restano verdi. Raw:
`brain-anomaly-cost-{baseline-warmup,before-warmup,after-warmup,before,after}-2026-12-27.json`,
`brain-anomaly-integrated-{baseline,before,before-r2,after,after-r2,after-r3}-2026-12-27.json`.
Limiti: nessun target di capacita' definito, nessun soak/multi-worker;
i numeri in-process non sono capacita' di produzione.

### 19.3 P3 — resolve veritiero e verifica indipendente della remediation

L'alert (e l'incidente) si chiude solo se ogni remediation registrata ha
stato `verified`. Un ACK dell'agente dimostra l'esecuzione, non l'esito:
`ack_remediation_status()` normalizza `ok`, `success`, `verified`,
`completed`, `executed` in `ack_ok`; il webhook di un playbook con risposta
2xx registra `ack_ok`, mai `verified`. `resolve` con una remediation non
verificata risponde 409 con `Cannot resolve alert with unverified
remediation: ...` e audit `refused_unverified_remediation`; `queued`,
`pending_approval`, `rejected`, `unsupported`, `failed`, `timeout`,
`offline`, `error`, `denied`, `ack_ok`, `ok`, `success`, `completed`,
`executed` restano bloccanti. Solo `verified` sblocca.

Endpoint additivo approvato in sessione (nessuna migrazione, nessun cambio
schema condiviso):
`POST /api/v1/telemetry/remediations/{remediation_id}/verify`,
permesso `triage` (analyst/admin; viewer/responder 403). Body:
`{"outcome": "verified"|"failed", "reason": "min 3 max 500 caratteri",
"evidence": {...}}` (`evidence` opzionale, oggetto sanificato, massimo 8192
byte; oltre il limite 400). Risposte: 200 con `_remediation_out` +
`verification` + `idempotent`; 404 se non trovata; 400 evidenza/motivo non
validi; 409 se lo stato non e' verificabile, se `failed` arriva su
`verified`, o se `verified` arriva senza ACK positivo; ogni rifiuto 409 e'
auditato `remediation_outcome_verify_refused`.

Regole di stato in `app/services/alert_lifecycle.py`:
- `verified` e' accettato solo da `ack_ok` (o legacy `ok`/`success`);
- `failed` e' accettato da `ack_ok`, `failed`, `timeout`, `offline`, `error`,
  `denied`;
- `verified` e' idempotente (200, `idempotent=true`, nessuna nuova audit);
- un `failed` su `verified` e' rifiutato 409;
- `RemediationAction.details` riceve il marker
  `[outcome=... by=... at=... reason=... evidence_sha256=...]` (troncato a
  2000 caratteri); audit `remediation_outcome_verified` /
  `remediation_outcome_failed` con attore, motivazione, evidenza sanificata
  e hash; l'evidenza e' sanificata con `sanitize_event` e limitata;
- `verified: bool` additivo e' esposto negli oggetti remediation di
  `GET /api/v1/telemetry/alerts/{alert_id}`, `GET /api/v1/telemetry/remediations`,
  risposta di approvazione e di verifica, e nel blocco `remediation_evidence`
  di resolve; `status` resta la fonte primaria (solo `status=="verified"` e'
  verificato).

Test: `tests/test_alert_resolve_truth.py`, `tests/test_remediation_truth.py`,
`tests/test_approval_gate.py`, `tests/integration/test_alert_disposition.py`,
`tests/integration/test_approval_gate_api.py` (aggiornato: `ok` manuale non
sblocca, solo `/verify` indipendente sblocca; 4 passed). Verifica mirata P3
(`test_detection_profile_auth.py`, `test_alert_resolve_truth.py`,
`test_remediation_truth.py`, `test_alert_explanation.py`): **48 passed**.
Limiti: apply/rollback e verifica dell'esito su host reale o multi-worker
restano **BLOCKED** (nessun host isolato autorizzato; nessun mock usato come
prova di host reale).

### 19.4 Matrice claim -> codice -> test/evidenza -> stato/blocker

| Claim/area | Codice | Test/evidenza | Stato e blocker |
|---|---|---|---|
| Profilo dev governato server, fail-closed, audit, marker client ignorato | `services/detection_profile.py`, `api/v1/telemetry.py`, `services/telemetry_service.py`, `services/redis_consumer.py` | `tests/test_dev_workload_profile.py`; `tests/integration/test_detection_profile_auth.py`; full suite 1342 passed | **PASS** su test; host dev reale **BLOCKED** |
| Detection/FP: regole fattuali vs contesto, anomalia robusta, UEBA, niente allowlist globale | `rules/heuristic_engine.py`, `services/anomaly_engine.py`, `services/ueba.py`, `services/detection_context.py`, fixture lab `tests/fixtures/dev_workload_cases.json` | `tests/test_dev_workload_profile.py`, `tests/test_false_positive_gates.py`, `tests/test_ueba.py`, `tests/test_heuristic_engine.py`; full suite | **PASS** comportamento/fixture lab `lab_only`; FP/precision/recall produzione **BLOCKED** (corpus operativo etichettato/autorizzato assente; nessun claim GA) |
| Spiegabilita' alert: fatti/inferenze/ignoti, severita' e confidenza separate, qualita'/sampling/drop_reason/fonte | `services/alert_explanation.py`, `api/v1/telemetry.py` (fallback `confidence` nel dettaglio) | `tests/test_alert_explanation.py` (include `event.drop_reason`), `tests/integration/test_alert_explanation_compat.py`; full suite | **PASS** su test; resa UI **NOT STARTED** (fuori ownership) |
| SentinelX/OSINT: provenance, freschezza, copertura, degradato; provider assente non rassicurante | `services/sentinelx.py`, `services/osint_service.py`, `api/v1/osint.py`, `api/v1/sentinelx.py` | `tests/test_sentinelx_osint_provenance.py`, `tests/test_sentinelx_provider_health.py`, `tests/integration/test_osint_no_credentials.py`; full suite | **PASS** senza credenziali/stub; provider reali **BLOCKED** (nessuna credenziale/quota) |
| Telegram: solo comandi read-only, chat autorizzata, test strutturato; non canale di approvazione | `services/telegram_notifier.py`, `api/v1/telegram.py` | `tests/test_telegram_test_contract.py`, test Telegram esistenti; full suite | **PASS** su test; bot/token/chat reali **BLOCKED** |
| Resolve veritiero: solo verifica indipendente sblocca; ACK/timeout/offline non successo | `services/alert_lifecycle.py`, `api/v1/telemetry.py`, `services/playbook_engine.py` | `tests/test_alert_resolve_truth.py`, `tests/test_remediation_truth.py`, `tests/integration/test_alert_disposition.py`, `tests/integration/test_approval_gate_api.py` | **PASS** su API/test; apply/rollback/verifica reale **BLOCKED** |
| Affidabilita'/telemetria: ingest, dedup/seq, qualita', rate-limit, finalizzazione | `services/telemetry_service.py`, `services/event_dedup.py`, `services/alert_lifecycle.py`, `api/v1/telemetry.py` | suite completa su Postgres/Redis disposable (`brain-full-suite-20261227.txt`): 1342 passed, 4 skipped | **PASS** su suite disposable; soak/5.000 eventi/s e multi-worker **NOT STARTED** |
| Prestazioni/consumo: costo anomaly in-process e percorso integrato PG/Redis | `services/anomaly_engine.py`, `scripts/bench_detection_cost.py`, `scripts/bench_anomaly_integrated.py` | 12 raw `docs/benchmarks/5.0/raw/brain-anomaly-*-2026-12-27.json`; sez. 19.2 | Misura riproducibile; **nessun PASS di capacita'**; varianza host, nessun soak |
| Profilo di detection: lettura effettiva via API | `services/detection_profile.py` (`effective_profile_state`), `api/schemas/common.py` (`DetectionProfileState`, `AgentResponse.detection_profile`), `api/v1/telemetry.py` (`GET /agents`) | `tests/test_dev_workload_profile.py`, `tests/test_fleet.py`, `tests/integration/test_detection_profile_auth.py`; full suite disposable `brain-full-suite-2026-12-27-profile-read.txt`: 1354 passed, 4 skipped | **PASS** su API/test; resa UI **NOT STARTED** (fuori ownership); nessun claim GA |
| Handoff API/UI Frontend/Ember | `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 7 | contratto su endpoint/campi esistenti e additivi; nessuna UI modificata | **NOT STARTED** lato UI (fuori ownership); backend **PASS** su test |

Verifica globale 2026-12-27: container Linux Brain Python 3.15.3 con
Postgres 16 e Redis 7 disposable (`brain-auth-verify-20261227-*`),
`REQUIRE_INTEGRATION=1`, comando
`env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest -q -p no:cacheprovider --no-cov -rs`:
**1342 passed, 4 skipped, 25 warnings in 76.86s**, exit 0. I 4 skipped sono
solo YARA nativo su Python 3.15 (non dichiarato PASS). Ruff sui file
modificati: exit 0; `git diff --check`: exit 0. Raw suite:
`docs/benchmarks/5.0/raw/brain-full-suite-20261227.txt`.

## 21. Lettura del profilo di detection effettivo (additiva) — 2026-12-27

Decisione approvata dal proprietario: esporre lo stato server-autorizzato
senza mutarlo, riusando la lista agenti esistente (nessun endpoint nuovo,
nessuna nuova semantica di stato, nessuna migrazione, nessuna modifica ai
contratti condivisi).

Codice:
- `aegis-brain/app/services/detection_profile.py`:
  `effective_profile_state(agent)` read-only e fail-closed; la fonte resta
  solo `Agent.meta["detection_profile"]` tramite `profile_from_agent`;
  restituisce `profile`, `authorized_by`, `user_id`, `reason`, `updated_at`;
  `authorized_by` e' limitato a 128 caratteri, `reason` a 500, `user_id`
  accetta solo interi non booleani, `updated_at` solo ISO valido (altrimenti
  `None`). Metadati mancanti o malformati danno `standard`; campi opzionali
  errati vengono sanitizzati senza errore 500. Nessuna mutazione e nessun
  audit in lettura.
- `aegis-brain/app/api/schemas/common.py`: `DetectionProfileState` e campo
  additivo `AgentResponse.detection_profile` con default sicuro
  (`profile="standard"`, altri campi `None`/vuoti).
- `aegis-brain/app/api/v1/telemetry.py`: `GET /api/v1/telemetry/agents`
  valorizza `detection_profile=effective_profile_state(a)` per ogni agente;
  la risposta di `PUT`/`DELETE` resta invariata (stessa forma con
  `agent_id` e `previous_profile`).

Contratto pubblico (additivo C1, documentato solo nei documenti Brain):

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

- RBAC: stessa dipendenza `get_current_user` della lista agenti; utenti
autenticati leggono (admin e non admin verificati), 401 senza token, nessun
nuovo permesso. Filtri `active_only`, `include_demo`, `site`, `limit` e
campi legacy restano invariati.
- Fail-closed: marker `capabilities.detection_profile="dev"` ignorato;
`Agent.meta` assente/corrotto/non-dizionario o entry non valida danno
`standard`; un `dev` con `authorized_by` vuoto fallisce chiuso.
- Compatibilita': i client legacy ignorano il campo; nessuna migrazione e
nessun dato esistente modificato; rollback = revert del commit (il campo
scompare, `Agent.meta` e audit restano intatti). La UI resta fuori ownership:
Frontend puo' consumare il campo dalla lista agenti, senza derivare lo stato
dall'audit.

Test ed evidenza (stack disposable PostgreSQL 16 + Redis 7,
`brain-profread-20261227-*`, `REQUIRE_INTEGRATION=1`):
- mirati: `test_dev_workload_profile.py`, `test_fleet.py`,
  `test_detection_profile_auth.py`, `test_telemetry.py`,
  `test_agent_last_event.py` -> **51 passed in 5.74s**, exit 0
  (`raw/brain-profile-read-targeted-2026-12-27.txt`); casi aggiunti:
  unit e integrazione per default `standard`, `dev` autorizzato con metadati,
  lettura admin e utente, 401, nessuna mutazione `Agent.meta`/audit, reset a
  `standard`, metadata malformata e campi opzionali errati sanificati, marker
  client ignorato, campi legacy preservati;
- suite completa: `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest -q -p no:cacheprovider --no-cov -rs` ->
  **1354 passed, 4 skipped, 25 warnings in 85.07s**, exit 0
  (`raw/brain-full-suite-2026-12-27-profile-read.txt`); i 4 skipped restano
  solo YARA nativo su Python 3.15;
- locale: `test_dev_workload_profile.py` + `test_fleet.py` -> 26 passed,
  exit 0; `ruff check` sui file modificati -> exit 0; `py_compile` -> exit 0.

Limiti: la lettura e' verificata solo con test/stack disposable; nessuna UI
modificata ne' verificata; nessun host reale; gate 60 minuti/soak 7 giorni,
apply/rollback reale, corpus operativo e provider/Telegram live restano
BLOCKED/NOT STARTED; nessun claim GA Brain/Aegis.

### 19.5 Handoff Frontend/Ember e limiti

Il contratto per la sessione Frontend e' in
`docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 7: endpoint
`PUT/DELETE .../detection-profile` (admin) con audit e stato autorizzato;
endpoint `POST .../remediations/{id}/verify` (`triage`) con body/risposte/
audit; campo additivo `verified` e stati remediation; `confidence` nel
dettaglio alert con fallback; guida a non mostrare come verdi ACK/timeout/
offline/stati non verificati e a non usare il marker client come
autorizzazione. Nessuna UI modificata e nessun contratto condiviso
(`docs/API_CONTRACTS_5.0.md`, `docs/PLAN_5.0/CONTRACTS.md`) toccato.

Gate aperti: corpus operativo etichettato/autorizzato assente (nessun claim
FP/precision/recall produzione); OSINT/Telegram reali non verificati;
remediation/verifica reale su host e multi-worker non provata; YARA skipped
su 3.15; stack live `127.0.0.1:13000` solo read-only e non usato come prova;
brain/Aegis non dichiarati GA.

## 20. Aggiornamento 2026-12-27: attestazione P1, carico Brain P2, inventario e handoff P3

Questa sezione aggiorna la matrice della sez. 19; le evidenze della wave
precedente restano valide come storico. Nessuna modifica a Frontend/UI,
Network/sensori, Kraken, agent Go, schema condiviso, migrazioni o workflow.

### 20.1 P1 — significato reale di `verified` e semantica di attestazione

**Esito:** `verified` significa **verifica tecnica indipendente dello stato
sul dispositivo** ed e' riservato a quel meccanismo. `POST
/api/v1/telemetry/remediations/{remediation_id}/verify` **non produce** tale
verifica: registra solo l'attestazione umana `operator_attested` con evidenza
obbligatoria, target-bound e fresca. La scelta e' stata approvata nel box
interattivo (opzione "Stato attestazione + evidenza obbligatoria", senza
migrazione); `resolve` accetta sia `verified` sia `operator_attested`
mostrando la seconda come attestazione umana.

- **Evidenza obbligatoria** per il successo: oggetto JSON sanificato, max 8192
  B; campi `target` (match case-insensitive con `RemediationAction.target`),
  `observed_state`, `method`, `observed_at` ISO-8601 con timezone; binding
  opzionali verificati `agent_id`/`alert_id`/`remediation_id`. `observed_at`
  max 900 s vecchio, max 120 s futuro, non precedente a
  `executed_at - 120 s`. Evidenza assente/malformata/oversize/stale/futura o
  con target/binding discordante -> 400, audit
  `remediation_outcome_verify_refused`, nessuna modifica di stato.
- **Permessi e audit:** `/verify` richiede permesso `triage` (analyst/admin);
  viewer/responder -> 403. Ogni successo registra
  `remediation_outcome_attested` con attore (`id`, `username`, `role`),
  remediation/alert/agente/action/target, stato precedente, evidenza
  sanificata e `evidence_sha256`; `failed` registra
  `remediation_outcome_failed`; i rifiuti registrano
  `remediation_outcome_verify_refused`; `details` contiene il marker
  `[outcome=operator_attested by=... at=... reason=... basis=operator_attestation
  evidence_sha256=...]`. `resolve_alert` include `remediation_evidence` con
  `verified`, `attested`, `resolution_satisfied`, `verification_basis`.
- **Precondizioni e stati:** l'attestazione di successo richiede ACK positivo
  (`ack_ok` o legacy `ok`/`success`) e agente target `online`; agente
  offline/stale/unknown -> 409. `failed` e' accettato dopo ACK di esecuzione
  (`ack_ok` o stati di esito `failed/timeout/offline/error/denied`).
  `operator_attested`, `verified` e `failed` sono terminali; un ACK tardivo non
  li sovrascrive (`_ACK_NON_EXECUTABLE_STATUSES` include anche `failed` e
  `rolled_back`; un ACK tardivo dopo `timeout`/`offline` puo' portare ad
  `ack_ok` ma non sblocca il resolve). Una remediation `operator_attested` o
  `failed` non puo' essere declassata o riscritta da un attore/evidenza
  diversi (409 + audit); replay identico (stesso attore + stesso hash)
  risponde 200 `idempotent=true` senza nuovo audit. `verified` tecnico non e'
  sovrascrivibile da `/verify` o da `failed`.
- **Risposta e campi additivi reali:** gli oggetti remediation espongono
  `verified`, `attested`, `resolution_satisfied`, `verification_basis`
  (`independent_technical` / `operator_attestation` / `null`). `verified` e'
  `status=="verified"`; `attested` e' `status=="operator_attested"`;
  `resolution_satisfied` e' vero per entrambi. `resolve` con remediation non
  soddisfatta -> 409 `Cannot resolve alert with unverified remediation: ...`.
  Non esistono ancora campo/endpoint pubblici per una verifica tecnica
  indipendente; se necessario va proposto come contratto additivo approvato.
  Dettaglio completo, esempi e comportamento UI:
  `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 3.6 e 7.2.
- **Test P1 (PostgreSQL reale disposable, non SQLite):** mirati su 5 file
  di test (`test_alert_resolve_truth.py`,
  `test_remediation_attestation_concurrency.py`,
  `test_approval_gate_api.py`, `test_remediation_truth.py`,
  `test_honeytoken_registry.py`; helper `tests/attestation_helpers.py`):
  **49 passed, 21 warnings in 9.34s**;
  coprono viewer/responder 403, evidenza assente/stale/futura/malformata/
  oversize/target errato, offline, replay idempotente, concorrenza reale PG,
  ACK tardivo dopo `failed`, blocco resolve su `failed`/`timeout`/`rolled_back`.
  Suite Brain completa: **1351 passed, 4 skipped, 25 warnings in 75.96s**,
  exit 0; raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-27-p1p2p3.txt`
  (i 4 skipped sono solo YARA nativo su Python 3.15).

### 20.2 P2 — harness e misura Brain/ingest a 5.000 eventi/s

Harness nuovo: `aegis-brain/scripts/bench_ingest_load.py`; usa
`scripts/bench_ingest.py` (endpoint reale `/api/v1/telemetry/report/batch`,
client container interno alla rete disposable) e `scripts/scale_observe.py`.
Seed di 100 agenti disposable con `device_token_proof`; reset solo DB
`*_bench_test` (guardia `ALLOW_NON_TEST_DB=1` non usata); agenti/segreti
test-only rimossi, non committati.

Ambiente misurato: Windows 11 Home 10.0.26300, Intel Core Ultra 9 285H,
host 32 GB (limite visibile container 12,54 GB), Docker Desktop 29.5.3
(WSL2 Linux 6.6.87.2), container Linux Brain Python 3.15.3; FastAPI 0.162.7,
SQLAlchemy 2.1.8, Uvicorn 0.54.0, asyncpg 0.32.0, redis-py 8.1.0,
pydantic 2.14.3; PostgreSQL 16.13-alpine, Redis 7.4.11-alpine.
Configurazione: Brain 6 worker, `cpus=6`, `memory=2g`,
`PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus`, `DB_POOL_SIZE=14`,
`DB_MAX_OVERFLOW=8`, `DEBUG=false`, `AEGIS_PROFILE=lab`, `MTLS_MODE=off`
(profilo lab; mTLS obbligatorio di produzione non coperto),
`ALLOW_OPEN_REGISTRATION=false`; PG 2 CPU/2 GiB, `max_connections=250`,
`shared_buffers=512MB`; Redis 1 CPU/1 GiB, `maxmemory 900mb`,
`maxmemory-policy noeviction`, persistenza off. Autenticazione agente attiva
(token + revocation check); `http h11`; rate guard/dedup reali non allentati.

Comando client (eseguito in container sulla rete `brain-ga-20261227-load-net`;
base HTTP interna perche' la porta host Docker non era raggiungibile dalla
workstation; segreti test-only generati al momento):

```text
python scripts/bench_ingest_load.py \
  --base http://brain-ga-20261227-load-brain:8000 \
  --database-url postgresql+asyncpg://postgres:test@brain-ga-20261227-load-pg:5432/aegis_bench_test \
  --redis-url redis://brain-ga-20261227-load-redis:6379/0 \
  --hosts 100 --batch-size 20 \
  --ramp 500:20,1000:20,2000:20,3000:20,4000:20,5000:20 \
  --sustained-eps 5000 --sustained-seconds 120 --report-interval 5 --timeout 15 \
  --out /repo/docs/benchmarks/5.0/raw/brain-ingest-load-2026-12-27.json
```

Il harness scrive sempre il JSON e termina `0` solo se tutte le fasi hanno
`exit_code=0` e la fase sustained supera le soglie configurate; in caso
contrario termina `2` (ramo di fallimento verificato con test locale del
`main`, oltre al run reale sotto con exit 0).

Observer eseguito in parallelo con `--base ''` (l'observer host non aveva base
HTTP; `health_failures=69` e `availability.brain=0` nel raw derivano da
`brain: no base URL`, non sono errori applicativi Brain; le metriche applicative
sono nel JSON harness) e contenitori `--containers
brain-ga-20261227-load-brain,brain-ga-20261227-load-pg,brain-ga-20261227-load-redis`.

Payload/workload: 100 agenti, batch 20 eventi `SYSTEM_METRICS` sintetici
(`agent_id`, `event_id` univoco, `timestamp` UTC, `cpu_usage`, `ram_usage`,
`disk_free`, `disk_total`), 50 eventi/s per agente, circa 250 richieste/s a
5.000 eventi/s. Misura il percorso fast-metrics batch con auth, rate guard,
dedup, scritture PostgreSQL e rete; **non** copre il mix process/detection,
fan-out alert, OSINT/Telegram o payload EDR reali (`alert_rows=0`).

| Fase | Offerti | Accettati | Ratio | p50 | p95 | p99 | Errori/reject/dup/loss |
|---|---:|---:|---:|---:|---:|---:|---|
| ramp 500 ev/s × 20 s | 10.000 | 10.000 | 0,9989 | 112 ms | 174 ms | 206 ms | 0 / 0 / 0 / 0 |
| ramp 1.000 ev/s × 20 s | 20.000 | 20.000 | 0,9989 | 126 ms | 202 ms | 262 ms | 0 / 0 / 0 / 0 |
| ramp 2.000 ev/s × 20 s | 40.000 | 40.000 | 0,9989 | 102 ms | 172 ms | 218 ms | 0 / 0 / 0 / 0 |
| ramp 3.000 ev/s × 20 s | 60.000 | 60.000 | 0,9989 | 102 ms | 189 ms | 228 ms | 0 / 0 / 0 / 0 |
| ramp 4.000 ev/s × 20 s | 80.000 | 80.000 | 0,9988 | 111 ms | 178 ms | 208 ms | 0 / 0 / 0 / 0 |
| ramp 5.000 ev/s × 20 s | 100.000 | 100.000 | 0,9989 | 103 ms | 180 ms | 222 ms | 0 / 0 / 0 / 0 |
| **sustained 5.000 ev/s × 120 s** | **600.000** | **600.000** | **0,9998** | **94 ms** | **175 ms** | **237 ms** | **0 / 0 / 0 / 0** |

Sustained: **4.999,24 ev/s**, 30.000 richieste HTTP 200 (250 req/s), 600.000
eventi misurati + 800 di warm-up, `lost_delta=0`, `queue_depth_max=0`,
`passed=true`, exit 0; latenza massima 548,7 ms. Crescita cumulativa fine run:
915.600 righe telemetry, DB +162.603.008 B (da 12.033.047 a 174.636.055 B),
Redis +152.001.400 B, `dbsize` +915.939 (da 10.300 a 926.239), 0 eviction,
0 deadlock, 0 lock waiter. Risorse: Brain CPU max 534,94% (limite 6 CPU,
mean ~148,49% nella finestra observer), RSS max ~890 MB / 2 GiB; PG CPU max
58,8%, RSS max ~472 MB / 2 GiB; Redis CPU max 36,38%, RSS max ~160 MB /
1 GiB. Observer: `pg_stat_statements` non installato, quindi nessun profilo
query-level; `xact_rollback` +~51k e `idle_in_transaction_max=42` osservati
senza errori applicativi/deadlock, non approfonditi oltre (coerenti con
chiusura sessioni/letture; nessun 5xx nel harness).

**Giudizio P2:** target 5.000 eventi/s **raggiunto** nel run disposable
(4.994,38 ev/s in ramp 5k, 4.999,24 ev/s sostenuti 120 s, zero perdite) sul
workload dichiarato e sull'hardware dichiarato. Non e' il gate ufficiale
60 minuti 100x5000 (richiede `pg_stat_statements`, host dedicato, PG/Redis
gestiti e finestra completa) ne' il soak 7 giorni: quei gate restano **NOT
STARTED/BLOCKED**. Nessuna ottimizzazione Brain necessaria per questo run;
nessun drop nascosto e nessun controllo disattivato. Raw:
`docs/benchmarks/5.0/raw/brain-ingest-load-2026-12-27.json`,
`brain-ingest-load-observe-2026-12-27.jsonl`,
`brain-ingest-load-observe-2026-12-27.summary.json`.

### 20.3 P3 — inventario read-only e handoff esatto WS-G/WS-R

Inventario (read-only, 2026-12-27): workstation Windows 11 Home 10.0.26300,
Intel Core Ultra 9 285H, 32 GB, Docker Desktop 29.5.3/WSL2 Linux 6.6.87.2 —
condivisa, non isolata/autorizzata per test mutativi o remediation; nessuna
elevazione UAC eseguita. Lo stack live/condiviso (Brain, DB, Redis, Frontend,
Kraken, ecc.) e' read-only e `http://127.0.0.1:13000/` non e' stato usato per
richieste mutative (non raggiungibile dalla workstation in questa sessione).
I container disposable `brain-ga-20261227-load-*` erano infrastruttura di
benchmark, non device gestiti. Non risultano VM Windows/Linux isolate, host
SSH o credenziali/target autorizzati nel workspace; nessuna scansione di rete
e nessuna presunzione di host; nessun agente Go installato su un device
target. Quindi **apply/rollback/stato device reale sono BLOCKED**; i test
disposable Brain-owned (P1 concorrenza PG, API, Telegram, suite completa)
sono stati eseguiti e non vanno presentati come remediation reale verificata.

Handoff per i proprietari WS-G (agente/canali) e WS-R (applier/rimedia):

1. **Contratto Brain esistente da rispettare.** Claim comandi:
   `GET /api/v1/telemetry/commands` o `/commands/batch` (auth agente); ACK:
   `POST /api/v1/telemetry/commands/ack` con `{command, status, details,
   alert_id, delivery_id}`. `delivery_id` correla in Redis la remediation
   esatta (`aegis:commands:delivery:<id>`, TTL 7 giorni) e deve essere
   riportato nell'ACK; `alert_id` e' il fallback. Brain considera `ack_ok`
   (o legacy `ok`/`success`) solo esecuzione registrata: non e' `verified` e
   non sblocca il resolve. Un ACK `failed`/`timeout`/`offline`/`error`/`denied`
   produce l'esito corrispondente; gli stati terminali `operator_attested`,
   `verified`, `failed`, `rolled_back` non vengono sovrascritti da ACK tardivi.
   Consegna/ACK duplicati devono restare idempotenti; il claim deve propagare
   `delivery_id` e `deliveryAttempt`.
2. **WS-G — apply/rollback/ACK.** Eseguire solo comandi allowlist; nessuna
   modifica di policy/alert da parte dell'agente; heartbeat mantenuto <15 min
   durante l'attestazione (altrimenti Brain vede `stale`/`offline` e `/verify`
   rifiuta). Classificare l'ACK in modo veritiero: `ok` solo dopo
   l'applicazione effettiva; `failed` su errore/rifiuto/rollback non riuscito;
   `timeout` su mancata esecuzione entro il tempo; `rolled_back` solo dopo
   rollback confermato; mai `ok` per comando solo accodato. In caso di
   risposta persa, il replay ACK con lo stesso `delivery_id` non deve duplicare
   azioni; un ACK tardivo dopo `failed`/`rolled_back` non cambia Brain. Criteri
   di accettazione: test Go di claim/ack/retry/recovery e prova live su target
   isolato autorizzato; nessuna dichiarazione di verifica basata su fake
   applier.
3. **WS-R — stato device e verifica tecnica.** Per ogni azione
   (`kill_process`, `block_ip`, `isolate_host`, `quarantine_binary`, ...,
   `POLICY_APPLY`/`POLICY_ROLLBACK`/`POLICY_STATE`) serve: identita' target,
   esito reale, handle di rollback, errore/exit details, stato del device
   osservato dopo l'applicazione e prova di rollback quando richiesto. Lo
   stato osservato deve essere prodotto da una sonda indipendente sul device
   (non dall'ACK o da un input umano) e includere almeno `target`,
   `observed_state`, `method`, `observed_at` UTC, `agent_id`, `alert_id`,
   `remediation_id`, `delivery_id`, piu' provenance/freschezza. Brain oggi
   **non ha** un endpoint pubblico che scriva `verified` tecnico: `/verify`
   registra solo `operator_attested`. Un ingest di verifica tecnica richiede
   proposta additiva con consumer, compatibilita', rollout e rollback e
   approvazione nel box prima di essere introdotto; l'handoff qui definisce
   il contenuto minimo richiesto, non un contratto gia' attivo. Regressioni
   richieste prima del passaggio live: apply riuscito -> sonda -> ACK ok;
   apply fallito/rollback fallito -> mai `ok`/`rolled_back` falso; timeout e
   ACK tardivo; offline/stale; stato discordante; richieste concorrenti;
   audit con attore/agente/delivery/remediation; resolve bloccato su
   `failed`/`timeout`/`rolled_back`.
4. **Esecuzione sicura dei test WS-G/WS-R.** Prima di ogni test mutativo:
   collision check, consenso separato se alto impatto, UAC solo via box
   interattivo; target isolato o disposable; rollback pianificato e verificato;
   cleanup delle risorse. In assenza di tale target questi test restano
   **BLOCKED**; i test Brain disposable coprono solo il lato API/stato/audit
   e non provano la remediation reale.

### 20.4 FP, OSINT e Telegram — verifica aggiuntiva

- **False positive:** test esistenti verificati per benigni, burst/loopback,
  campi mancanti, sensori degradati, duplicati e stati anomali
  (`test_false_positive_gates.py`, `test_dev_workload_profile.py`,
  `test_heuristic_engine.py`, fixture `lab_only`); nessuna regressione
  riproducibile trovata, nessun test sintetico spacciato per corpus operativo.
  Corpus operativo etichettato/autorizzato, precision/recall e FP rate
  produzione restano **BLOCKED**.
- **OSINT:** test deterministici offline esistenti confermano provider
  mancante/down/timeout/rate-limit/stale/malformato mai `known`/pulito e
  provenance/freschezza/copertura/flag `degraded` conservati; nessuna
  credenziale/quota reale, nessuna chiamata live presunta; gate provider-live
  **BLOCKED**. Dettaglio in `docs/SENTINELX_OSINT.md` sez. 7-8.
- **Telegram:** aggiunto test
  `test_authorized_chat_commands_cannot_mutate_alerts_or_audit` in
  `tests/test_telegram_ux.py`: comandi read-only da chat autorizzata non
  modificano alert/policy/audit; restano coperti chat non autorizzata,
  settings `manage` e RBAC. Test mirati FP/OSINT/Telegram/verifica (11 file):
  **275 passed, 21 warnings in 9.45s**. Bot/token/chat reali **BLOCKED**
  (nessuna credenziale autorizzata).

### 20.5 Matrice stato corrente (sez. 20)

| Area | Stato | Evidenza / limite |
|---|---|---|
| P1 semantica attestazione vs verifica tecnica | **PASS** (API/test; nessuna verifica tecnica ancora prodotta) | sez. 20.1; 1351 passed/4 skipped; 49 mirati; `verified` tecnico non implementato |
| P1 evidenza obbligatoria, ruoli, audit, replay, concorrenza PG, ACK tardivo | **PASS** (disposable PG reale) | test mirati + raw suite; nessuna migration |
| P2 harness riproducibile ingest+osservatore | **PASS** | `bench_ingest_load.py`, raw JSON/JSONL; workload `SYSTEM_METRICS` batch |
| P2 5.000 ev/s sostenuti 120 s | **PASS per la misura** (4.999,24 ev/s, 0 perdite) | sez. 20.2; non gate ufficiale 60 minuti/soak |
| P2 gate ufficiale 60 minuti 100x5000 + `pg_stat_statements` + host dedicato | **NOT STARTED/BLOCKED** | `scale-100x5000.md`; `pg_stat_statements` assente; host condiviso |
| P2 soak reale 7 giorni | **NOT STARTED** | non sostituito da 120 s |
| P3 inventario target read-only | **PASS** (nessun target isolato autorizzato) | sez. 20.3 |
| P3 test disposable lato Brain | **PASS** | suite completa + test P1/Telegram |
| P3 apply/rollback/stato device e verifica tecnica reale | **BLOCKED** | handoff WS-G/WS-R; nessun target autorizzato; nessun `verified` tecnico |
| FP/precision/recall produzione | **BLOCKED** | corpus operativo assente |
| OSINT/provider e Telegram reali | **BLOCKED** | nessuna credenziale/quota; test offline PASS |
| YARA nativo | **NOT STARTED/SKIPPED** | 4 skipped su Python 3.15 |
| Handoff Frontend/UI | **PASS** backend/handoff; UI **NOT STARTED** | `brain-ember-integration-response.md` sez. 7; UI fuori ownership |
| CI | **NOT STARTED/verifica read-only separata** | failure preesistenti fuori scope (Frontend axios/es-toolkit, Kraken `auth.py` F401, Trivy) |
| GA Brain/Aegis | **NON DICHIARATA** | gate ufficiali sopra non provati |
