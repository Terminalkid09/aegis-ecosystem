# SentinelX e arricchimento OSINT (Brain)

Stato: 2026-12-25, branch `feat/brain` (worktree locale, nessun commit).
Ambito: `aegis-brain/app/services/osint_service.py` e
`aegis-brain/app/services/sentinelx.py`. Questo documento descrive il
comportamento implementato e verificato con test e dipendenze reali; non
dichiara verifiche live verso provider esterni (nessuna credenziale/quota
autorizzata in questa sessione).

## 1. Fonti, input e dati inviati

| Indicatore | Provider/input | Dato usato come reputazione |
|---|---|---|
| IP | VirusTotal `/api/v3/ip_addresses/{ip}` | `malicious`, `suspicious`, `harmless`, `undetected` |
| IP | AbuseIPDB `/api/v2/check?ipAddress={ip}` | `abuseConfidenceScore` (0-100) |
| IP | Shodan `/shodan/host/{ip}` | contesto (`country`, `org`, `isp`), non verdetto |
| Dominio | VirusTotal `/api/v3/domains/{domain}` | `malicious`, `suspicious`, `harmless`, `undetected` |
| Dominio | Risoluzione DNS di sistema (timeout 2 s) | contesto (`resolved_ip`), mai verdetto |

- L'input viene validato con `ipaddress.ip_address` o regex di dominio; un
  input non valido produce `invalid_ip` / `invalid_domain` senza chiamate
  esterne. `GET /api/v1/osint/ip/<non-ip>` risponde `400` (verificato in E2E).
- Le chiavi provider vengono lette da env o override DB
  (`integration_settings.get_key`, env con precedenza). Senza chiave il
  provider restituisce `{"error": "api_key_not_configured"}` e non viene
  contattato.
- L'arricchimento automatico dai flussi connessi (`observe_flow`) non chiama
  provider sul percorso della richiesta: indicatori non in cache vengono
  accodati a un task in background, con cooldown 300 s per indicatore e solo
  se almeno un provider risulta configurato.
- Privacy: l'IP o dominio osservato viene inviato ai provider esterni
  configurati (e il dominio al resolver DNS di sistema). Non vengono inviati
  altri campi dell'evento, hostname o processi. I risultati sono salvati in
  `OSINTReport` (e `IPReputation` per gli IP) nel database Brain.

## 2. Provenance, freshness, TTL e cache

Ogni verdetto (`evaluate_ip_report`, `evaluate_domain_report`) espone:

- `coverage`: `authoritative`, `responded`, `missing`, `complete`.
- `provenance`: stato per provider (`ok` oppure codice errore), `origin`
  (`cache` / `live` / `unavailable`), `fetched_at`, `age_seconds`,
  `cache_hit`, `cached_until`, `ttl_s`, `stale`.
- `freshness`: gli stessi dati temporali usati per la decisione.
- `conflicts`: lista di conflitti tra fonti (IP); `degraded` indica copertura
  incompleta, errore provider o dato stale.
- `evidence`: solo i campi numerici/contesto usati per il verdetto.

TTL e cache:

- `OSINT_CACHE_TTL` (default 86400 s) si applica ai verdetti completi e non
  degradati.
- Copertura parziale: cache 300 s, per ritentare prima di un dato completo.
- Tutti i provider falliti (`source == "none"`): cache 60 s; nessun martellamento.
- La cache è in `OSINTReport` con `cached_until >= now`; un record scaduto
  non viene riusato e viene segnato `stale` nella provenance.
- `IPReputation` non viene declassata da un'osservazione parziale/clean
  successiva: un label `malicious`/`suspicious` già noto non viene
  sovrascritto da `unknown`/`known`, e una risposta degradata non sostituisce
  una riga `known` con dettagli incompleti.

## 3. Verdetto e confidence (niente "clean" da dati mancanti)

IP:

- `virustotal` è utilizzabile solo con statistiche reali (`total > 0` e nessun
  `error`); `abuseipdb` solo con `abuseConfidenceScore`; `shodan` solo come
  contesto e non conta per la copertura autorevole.
- Segnali: VirusTotal `malicious/total > 0.1` o `suspicious > 0`; AbuseIPDB
  `score >= 20`.
- `malicious` se VirusTotal `malicious/total > 0.3` oppure AbuseIPDB
  `score >= 50`; `suspicious` con le soglie di segnale.
- `known` solo con copertura completa di entrambi i provider autorevoli,
  nessun segnale e dato fresco; altrimenti `unknown`. Un risultato clean di un
  provider con l'altro autorevole mancante/down non diventa `known`.
- `confidence`: `0` per `known`/`unknown`; per `malicious`/`suspicious` è il
  massimo tra percentuale VirusTotal e score AbuseIPDB, clampato 0-100.
- Conflitto esplicito quando un provider segnala e l'altro è clean
  (`virustotal_signal_vs_abuseipdb_clean` o viceversa).

Dominio:

- VirusTotal è l'unico autorevole; DNS è contesto (un lookup DNS fallito non
  rende inutilizzabile VirusTotal e non è evidenza di reputazione).
- `malicious` se `malicious >= 2` o `malicious/total >= 0.2`; `suspicious`
  con `malicious >= 1` o `suspicious >= 1`; `known` solo con VirusTotal
  utilizzabile, nessun segnale e dato fresco; altrimenti `unknown`.
- Confidence dominio: `min(100, malicious*20 + suspicious*5)` per
  `malicious`/`suspicious`, `0` per `known`/`unknown`.

Un provider giù, una chiave mancante, un timeout o un dato stale non
producono mai automaticamente `known`: il verdetto resta `unknown` (salvo
evidenza positiva) e `degraded=true`.

## 4. Timeout, rate limit, error fallback

- Una sola richiesta per provider, timeout 10 s, nessun retry automatico
  (protezione quota).
- Errori HTTP mappati: `429 -> rate_limited`, `401/403 -> auth_error`,
  `404 -> not_found`, altri -> `provider_error`; eccezioni ->
  `{"error":"exception","exception":"<Classe>"}`.
- Una risposta HTTP 200 con JSON non valido o campi mancanti/malformati
  (contatori VirusTotal non interi/non negativi, `abuseConfidenceScore` non
  numerico o fuori 0..100, contesto Shodan vuoto) diventa
  `{"error":"malformed_response"}`: non e' `ok`, non produce un verdetto
  `known` e usa la cache breve di 60 s. La provenance SentinelX marca il
  provider come `malformed_response` anche per payload presenti in cache.
- Le risposte di errore e i log non includono URL, header o chiavi API.
- Rate limiting/cooldown applicativi: cooldown Redis `sentinelx:cd:<key>` con
  fallback in-memory limitato a 1024 voci se Redis non è disponibile; usato
  per evitare alert duplicati sul flusso (default `DEFAULT_COOLDOWN_S`) e per
  l'arricchimento background (300 s per indicatore).
- Se `enrich_ip`/`enrich_domain` ricevono un'eccezione dal fetch, il verdetto
  diventa `unknown` con `source=none`/`degraded=true`; l'ingest non viene
  interrotto.

## 5. Regole, proposte e audit

- Le regole SentinelX sono caricate dal DB/config con merge degli override;
  l'API espone provider configurati e regole pubbliche senza segreti.
- Le proposte di regole nascono da verdetto/indicatore e vengono deduplicate
  contro proposte/regole attive equivalenti; non sono applicate
  automaticamente.
- I verdetti e gli alert generati includono provenance/freshness/coverage/
  conflicts/degraded nelle evidenze; le risposte sui provider non vengono
  presentate come ground truth.

## 6. Limiti e verifiche

Verificato con test unitari/integrazione (Postgres e Redis reali disposable)
in `tests/test_sentinelx_osint_provenance.py` e test esistenti
`tests/test_sentinelx.py`, `tests/test_osint.py`: gestione di provider
mancanti/down/rate-limited/timeout/stale, conflitti, copertura completa,
TTL, sanitizzazione errori, input non valido. Il test E2E contro Brain avviato
verifica validazione input (`/api/v1/osint/ip/not-an-ip` -> 400) e le viste
`/api/v1/sentinelx/verdicts` e `/rules`.

Non verificato: chiamate reali a VirusTotal, AbuseIPDB e Shodan (nessuna
credenziale/quota autorizzata); qualità dei dati live, limiti di quota reali
e comportamento DNS esterno. Il contratto degli endpoint e i nomi delle
variabili d'ambiente restano invariati (nessuna modifica C1/C4).


## 7. Verifica 2026-12-27

Nessuna modifica di comportamento in questa data: il contratto sopra e'
stato rieseguito con la suite Brain su Postgres 16/Redis 7 disposable.
`tests/test_sentinelx_osint_provenance.py` e
`tests/integration/test_osint_no_credentials.py` confermano che provider
mancanti/down/rate-limited/timeout/stale/malformati e chiavi assenti non
producono mai un verdetto `known`/pulito e conservano provenance, freschezza,
copertura e flag `degraded`; la suite completa ha dato 1342 passed, 4 skipped
(solo YARA nativo su Python 3.15). Restano **BLOCKED** le chiamate reali a
VirusTotal/AbuseIPDB/Shodan (nessuna credenziale/quota autorizzata) e la
qualita' dei dati live. Handoff UI in
`docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 7.3: un
provider non disponibile non deve apparire verde in UI.


## 8. Verifica aggiuntiva 2026-12-27 (P1/P2/P3)

Nessuna modifica di codice OSINT/provider in questa data. Suite mirata
FP/OSINT/Telegram/verifica (11 file) su PostgreSQL 16/Redis 7 disposable:
**275 passed, 21 warnings in 9.45s**; suite Brain completa: **1351 passed,
4 skipped, 25 warnings in 75.96s** (solo YARA nativo skipped su Python 3.15).
Aggiunto in `tests/test_telegram_ux.py` il test
`test_authorized_chat_commands_cannot_mutate_alerts_or_audit`: anche una chat
Telegram autorizzata non puo' modificare alert/policy/audit; restano coperti
chat non autorizzata, comandi settings `manage` e RBAC. I test deterministici
offline confermano che provider mancante/down/timeout/rate-limit/stale/
malformato non diventano `clean`/`known`. Il gate provider-live e
Telegram-bot restano **BLOCKED** (nessuna credenziale/quota autorizzata) e
il corpus operativo etichettato resta **BLOCKED**; nessuna chiamata live e'
stata simulata come prova di produzione.


## 9. Verifica 2026-12-29 (Sessione 04)

Nessuna modifica di codice SentinelX/OSINT in questa data: il contratto e'
stato verificato contro i test offline/mock deterministici
(`test_sentinelx_osint_provenance.py`, `test_sentinelx_provider_health.py`,
`test_sentinelx.py`, `test_osint.py`) e la suite Brain completa su
PostgreSQL 16/Redis 7 disposable (esito nel blocco `STATUS.md` del branch
`5.0/par-brain-detection`). Confermati senza modifiche:

- provider mancante, non configurato, rate-limited, timeout, errore o payload
  malformato -> `unknown`/`degraded`, mai `clean`/`known`;
- dati stale/scaduti o copertura parziale non diventano verdetto pulito;
- provenance/freshness/coverage/conflicts restano nell'evidenza, TTL corto per
  copertura parziale/fallita, reputazione `known bad` non cancellata da
  osservazioni parziali;
- le proposte di regole SentinelX restano bozze (`proposed`, review admin
  richiesta) e non applicate automaticamente;
- nessun segreto/chiave API nei messaggi d'errore o nelle risposte.

Restano **BLOCKED** i provider reali (VirusTotal/AbuseIPDB/Shodan) per
assenza di credenziali/quota autorizzate e la qualita' dei dati live; il
corpus operativo etichettato resta **BLOCKED**. La UI deve continuare a
mostrare degradazione/non disponibilita' senza verde fuorviante (handoff 06
invariato, sez. 7.3 di `brain-ember-integration-response.md`).


## 10. Hardening 2026-12-30 (Sessione 04 follow-up): multi-field extraction, notify and badges

This section extends the offline/mock SENTINELX behavior; real providers and
Telegram delivery stay BLOCKED.

Extraction and propagation:
- `app/services/sentinelx.py` adds `extract_alert_indicators_detailed(alert)`:
  scans `description`, `process_name`, `process_path`, `event_type` and nested
  `evidence` (depth 6) for public IPs (via `is_global`), domains (including URL
  hosts), HTTP(S) URLs and sha256-style hashes. It returns `ips`, `domains`,
  `urls`, `hashes`, `field_sources`, `indicator_fields`,
  `source_command_line` and `fields_scanned`. `extract_alert_indicators` stays
  as a compatibility wrapper returning `(ips, domains)`.
- Flow extraction additionally reads `dns_answers`, `dns_queries`, `http_host`,
  `sni` and `url`; private/internal hosts stay excluded from domain reputation.
- `alert_enrichment.py` uses the detailed extractor, propagates
  `matched_fields` -> `indicator_fields`, related `source_urls` and
  `source_command_line` into the SentinelX context, stores `_extraction` in the
  threat report, and after commit publishes the alert on the bus and calls
  `telegram_notifier.notify_alert(db, item)` for each created alert (separate
  try/except boundaries so one channel cannot block the other).

Badges and notes:
- `provider_health` adds `badge` (`blocked`, `unverified`, `ok`, `degraded`),
  `degraded` and `note`; missing/unknown configuration is `blocked`/`LAB-ONLY`,
  a provider error or stale state is `unverified`/`DEGRADED`, never green.
- `/api/v1/sentinelx/rules` adds `osint_status`: `mode` (`lab-only`,
  `degraded`, `live`), `badge` (`LAB-ONLY`, `DEGRADED`, `OK`), `degraded`,
  `blocked`, `degraded_providers`, `unverified` and `note`.
- `/api/v1/detections/coverage` and `/network-coverage` add additive
  `validation` (`badge=BLOCKED`, `gate=AUD-29-13`, `scope=lab-only`).
- Frontend `SentinelX` displays the OSINT status badge/note and per-provider
  health badge/note. `npm run build` passed; no browser visual check was done.

Evidence: full Brain suite on disposable PostgreSQL 16/Redis 7 (2026-12-30):
1365 passed, 8 skipped, exit 0
(`docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session04-followup.txt`);
focused tests `test_sentinelx*.py`, `test_osint.py`, `test_detection_context.py`,
`test_alert_explanation.py`, `test_alert_policy.py`,
`test_heuristic_engine.py`, `test_network_coverage.py`. Existing mock/offline
limits stay: real VirusTotal/AbuseIPDB/Shodan calls, live quality and real
Telegram delivery are BLOCKED (no credentials/quota). The client does not
support native sound; no workaround was simulated.
