# Kraken 5.0 — handoff Frontend (`feat/frontend` → `feat/kraken`)

Data: 2026-12-26 (aggiornamento triage C/C++ e pipeline sensori),
aggiornato 2026-12-30 (Lab ritirato, VM Deception high-interaction opt-in),
aggiornato 2026-12-31 (dati operatore: dettaglio redatto, context, telemetria
VM e allineamento `Kraken.tsx`), aggiornato 2027-01-01 (nota handoff
timeline/VM, check harness 21/21, correlazione VM candidata in timeline).
Punta Kraken verificata: `9f966ae` (backend 2027-01-01) per questo
aggiornamento; in precedenza `af9470c` (hardening 2026-12-31), `ad423b2` (base corsia
`5.0/par-kraken-deception`, con UI Lab rimossa e runtime VM Deception),
`6e46d49` (pipeline sensori K3), `2de4200` (triage statico C/C++), sopra
`ebee3b2`/`f99df51`
(backup status/RPO e restore fail-closed `a2ab8a7`, drill failure-mode
`91feab6`, regressione lockout VM `f99df51`; precedenti `b57dca7`, `4bc30f5`,
`ab68c66`; precedenti `31a74f2`/`52698c3` docs-only). Documento di sola
riconciliazione: questa
corsia Kraken **non copia né modifica** file del branch Frontend. Le
modifiche UI Frontend restano di proprietà Frontend/coordinatore e vanno
riconciliate sul branch Kraken senza regressioni del backend K4 già presente
qui.

## Aggiornamento UI 2027-01-01

- Events: colonna `Context / threat` con badge di contesto (lab/sensor) e
  badge Known threat separato; dialog Dettaglio/Timeline con markup a classi
  CSS; Provenance timeline mostra anche `inferred`.
- Dashboard: overlay `chart-empty` per timeline, paesi, sensori e azioni;
  etichette paese lunghe troncate a 22 caratteri nel grafico (testo completo
  nel tooltip e nella tabella accessibile); pannello VM telemetry con
  classi `.k-telemetry*` e provenance Observed/Inferred/Not observed.
- Analysis: colonna `Expires` non va a capo; il contratto dei campi resta
  quello descritto sotto.

## Riferimenti verificati

- Branch `feat/frontend`, commit `731394f` (`fix(kraken-ui): close verdict,
  SSO and a11y gaps on this branch`), base `532eda3` (precedente al backend
  K4 `static_triage`).
- File Kraken standalone toccati da `731394f` (non presenti in questa
  corsia): `services/kraken/app/static/js/{analysis,dashboard,events,operations,sso}.js`
  e `services/kraken/app/templates/{dashboard,events,operations}.html`.
  Questo branch `feat/kraken` contiene già `renderStaticTriage`,
  `triageStatusBadge`, `verdict` esplicito e `analysis_status` in
  `analysis.js`; non sovrascrivere `analysis.js` con la versione Frontend.
- Documento Frontend di verifica: `docs/KRAKEN_UI_VERIFICATION_FE.md` sul
  branch Frontend (evidenza loro su stack isolati; non è evidenza di questa
  corsia).

## Contratto backend attuale (`feat/kraken`)

- `static_triage` separa stato (`complete|partial|unsupported|error`) e
  giudizio (`indicators_observed|no_indicators_in_declared_checks|inconclusive`);
  il verdetto non è mai `clean`/`safe`/`unknown`. Campi: `analysis_status`,
  `file_type`, `static_triage.verdict`, `verdict_reason`, `confidence`,
  `coverage`, `findings`, `structure`, `unknowns`, `next_step`.
  Dal 2026-12-26 (`2de4200`) sono additivi: top-level e blocco triage
  `sha256` (hash dell'intero file anche se l'analisi legge un prefisso
  bounded), `size`, `engine` (`{name: "kraken-static", version:
  "k4.1-lexical"}`), `error`; `static_triage.summary` (`checks_run`,
  `checks_limited`, `checks_skipped`, `findings_count`,
  `network_literals_count`, `statement`, `not_an_antivirus_verdict`);
  `static_triage.provenance` (`observed`/`inferred`/`not_run`/`offset_unit`);
  `network_literal_references` con riga/colonna/offset; findings con
  `column`/`end_offset`/`provenance`; struttura con `include_references` e
  colonna/offset; `limits` con `max_source_seconds` e
  `max_string_literals_scanned`. Un errore motore dà `analysis_status=error`
  e `verdict=inconclusive` con report strutturato; il job è `failed` ma
  conserva il report (mostrare l'errore, non “nessun indicatore”).
  La UI può mostrare i nuovi campi quando disponibili e ignorarli se assenti;
  nessun file UI è stato modificato qui.
- `GET /api/v1/ops/analysis-capabilities` espone per `kraken` il blocco
  `coverage` (`complete`, `partial_strings_only`, `unsupported`,
  `source_extensions`, `checks`, `skipped`, `limits`, `judgments`,
  `verdict_note`, più `engine`, `statuses` e limiti tempo/literal aggiornati)
  e una descrizione con C/C++ e “mai eseguito né compilato”.
  I sorgenti C/C++ (`.c/.h/.cpp/.cc/.cxx/.hpp/.hh`) sono `complete` con
  giudizio esplicito; un `.cpp` vuoto è `empty`/`unsupported`/`inconclusive`.
- Telemetria sensori (`6e46d49`): `GET /api/v1/ops/sensors/telemetry` accetta
  il bucket chiuso `unknown` (visibile come riga `disabled` con
  drop/last_error, label Prometheus chiusa `unknown`) e non fa sparire un nodo
  con profilo disabilitato/vuoto: restituisce il nodo `online`/`stale` con
  `enabled: []` e sei sensori `disabled` (`reason: "not in profile"`). Una
  riga non presente in `enabled` ha `status: "disabled"`; un sensore rimosso
  da un report non vuoto viene eliminato con reset dei gauge. La UI deve
  mostrare questi stati invece di trattare un nodo senza sensori come
  assente.
- Timeline (`6e46d49`): `provenance` include `observed`, `inferred` e
  `not_observed`; il flag `redacted` per comando è `true` solo per righe
  legacy mascherate in lettura (i comandi nuovi sono già redatti all'ingest).
  Redazione estesa a Cookie/Set-Cookie, credenziali in URL e
  sessionid/csrftoken; `ntlm_hash`/`password` esclusi da Telegram/outbox e
  solo presenza in timeline.
- `analysis.html` di questo branch descrive Kraken static con C/C++,
  strings/IOC, manifest ZIP, Sigma candidata e nessuna esecuzione.
- Native lab: **ritirato il 2026-12-30** (K4b fuori GA; `/api/v1/lab/*` →
  404, backend e UI rimossi in questa corsia: `lab.js` cancellato, pannello
  rimosso da `dashboard.html`, `operations.html`/`operations.js` senza form
  Lab, testi `activation.js`/`analysis.js` aggiornati, tab solo storico
  read-only). La UI deve presentare solo le due aree Deception e Analysis;
  lo storico `/ops/lab-runs` è dato legacy, non un runtime né una VM.
- Profili VM gestiti e Deception VM: `GET /api/v1/ops/analysis-capabilities`
  restituisce `managed_vm_profiles` (`runtime_implemented` top-level,
  `host_ready`, `reasons`, `profiles.high_interaction/dynamic_analysis` con
  `status`/`reason`, `deception_vm`, `provisioning`, `egress_policy`,
  `fallback`) e, per l'engine `detonation`, `managed_vm_profile`,
  `managed_vm_status`, `managed_vm_reason`; `reason` dell'engine non
  configurato include il motivo VM e dichiara assenza di fallback.
  `analysis.html` contiene `<p id="analysis-managed-vm">` e
  `analysis.js::applyCapabilities` lo popola con `textContent` (nessun HTML
  injection). Dal 2026-12-30 il runtime Deception high-interaction è
  implementato e opt-in: `runtime_implemented` top-level è `true` solo se
  Deception è abilitato, configurato e host-ready, ma
  `profiles.dynamic_analysis` resta sempre `not available` (Analysis non
  sbloccata). Dal 2027-01-01 `analysis.js::applyCapabilities` mostra sempre
  `profile.reason` quando `profile.status !== 'available'`, anche con
  `runtime_implemented=true` (Deception attivo), senza abilitare il sandbox;
  coperto dalle asserzioni statiche in `tests/unit/test_ui_k5.py`. Il test
  live opt-in `frontend/e2e/live-kraken-pages.spec.ts` controlla testo e
  assenza del Lab ma non è stato eseguito in questa sessione. Nuovi
  endpoint amministrativi Deception: `GET /api/v1/ops/deception/vm`
  (`ops:read`), `POST /api/v1/ops/deception/vm`, `POST .../{id}/reset`,
  `DELETE .../{id}`, `GET .../{id}/serial` (admin anche serial). La
  riconciliazione Frontend deve mantenere `#analysis-managed-vm`, non
  sostituirlo con un messaggio generico né riabilitare il sandbox come se il
  profilo VM Analysis fosse disponibile.
- Backup status/RPO: `GET /api/v1/ops/backup-status` (permesso `ops:read`,
  401 senza auth) restituisce `state` (`ok|stale|never_run|failed|invalid`),
  `alert`, `alert_reasons`, `rpo_target_seconds`, `rpo_exceeded`,
  `age_seconds`, `last_success`, `last_attempt`, `consecutive_failures`,
  `coverage`, `checksums_verified`, `status_file_present`. La UI Frontend
  può mostrare in Operations un banner/indicatore quando `alert=true` con
  stato/motivo, età dall'ultimo successo e ultimo errore redatto; non deve
  trasformare `never_run`/`invalid` in stato verde né inventare backup
  eseguiti. Il backend non espone segreti (solo nomi archivi, SHA-256,
  timestamp, stage/codice errore). Handoff separato per il mount dello status
  file nel compose confezionato in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`.
- Dati operatore (2026-12-31): `GET /api/v1/events/{id}` e la lista eventi
  restituiscono `malware_samples` con soli metadati (nessun `path`),
  `credential_attempts` con soli flag `password_present`/`ntlm_hash_present`,
  comandi redatti e campo calcolato `context` (`sensor` se `threat_tags != 'lab'`,
  altrimenti `lab`); la lista accetta il filtro additivo `context=sensor|lab`
  (422 per altri valori). `GET /api/v1/ops/deception/vm/telemetry`
  (`data:read`, `max_bytes` 1..8192, default 2048) espone stato VM, serial
  tail bounded redatto con flag/nota redazione, provenance
  (`observed`/`inferred`/`not_observed`) e `correlation.with_attack_sessions:
  false`; con VM assente `active=false` e motivo onesto. Il frontend Aegis
  `Kraken.tsx` è stato allineato in questa corsia: sensore da
  `extra.kraken.sensor || protocol` (fallback `process_name` solo ultima
  risorsa), badge `SENSOR`/`LAB`/`UNKNOWN` da `extra.kraken.context` con
  legenda, dettaglio con `Sensor`/`Context`. I dati operativi live restano
  nella console standalone; Aegis legge solo dati ingeriti/correlati.
- Correlazione sessione↔VM (2027-01-01): `GET /api/v1/events/{session_id}/timeline`
  include `vm_telemetry` (stati `candidate`, `time_window_only`,
  `not_correlated`, `unavailable`), calcolato da overlap finestra sessione/VM
  e `sensor_port`/`guest_port`; solo `candidate` allega serial tail redatto e
  `vm` senza path host; provenance observed/inferred/not_observed; nessuna
  identità attaccante/guest agent. La UI standalone mostra il blocco nella
  timeline; Aegis non fa proxy operativo. Dettagli in
  `docs/KRAKEN_SENSOR_TELEMETRY.md`.

## Riconciliazione richiesta (Frontend/coordinatore)

1. **Base e conflitti**: riallineare il branch Frontend alla base Kraken
   corrente (che include K4, K5 chart tables, telemetria K3, rimozione Lab,
   fix upload/backup, runtime Deception VM) prima di applicare `731394f`;
   risolvere i conflitti su `analysis.js`, `operations.js`, `dashboard.js`,
   `events.js`, `sso.js` e template mantenendo le funzioni K4 esistenti e
   senza reintrodurre UI/route Lab.
2. **Verdetto**: il commento Frontend “backend Kraken static non ha verdict”
   non è vero su `feat/kraken` attuale. `verdictBadge` può mantenere
   `unknown → not assessed` come fallback, ma non deve trasformare
   `no_indicators_in_declared_checks` / `inconclusive` / `indicators_observed`
   in `unknown` né aggiungere `clean`. `verdictExplanation(report)` va usata
   solo quando `reportVerdict(report) === 'unknown'` (es. nessun motore
   verdetto-capace); con il backend attuale `reportVerdict` restituisce il
   giudizio statico esplicito, quindi la spiegazione non deve sostituirlo.
   Conservare `renderStaticTriage`, `triageStatusBadge`, coverage e
   struttura del sorgente.
3. **SSO**: integrare l'allowlist `return` (`/events`, `/analysis`,
   `/operations`, `/plugins`, `/reports`, `/account`, fallback `./`),
   risoluzione relativa a `<base>/sso` per il mount suite `/kraken/`, lettura
   hash `#token=...&return=...`; non reintrodurre redirect aperti né path
   root-relative che escono da `/kraken/`.
4. **Cockpit/drill-through**: integrare il drill-through cockpit → `/kraken/events`
   (o path relativo corretto in suite) e i filtri SMB/RDP con retry;
   verificare che non dipenda da endpoint/route inesistenti su `feat/kraken`.
5. **Operations/dashboard**: integrare tab con `role=tablist/tab/tabpanel`,
   caricamento indipendente per pannello con errore+retry locale, tabelle
   grafici accessibili, mantenendo `tabIndex` e navigazione tastiera già
   coperte da `test_ui_k5.py`/smoke K5 di questo branch.
6. **Contratti aggiornati 2026-12-30**: verificare i campi
   `managed_vm_profiles`/`deception_vm` sopra; un test UI deve controllare che
   con `dynamic_analysis` non disponibile sia visibile il motivo del profilo
   (anche con `runtime_implemented=true` quando Deception è attivo) e che non
   esistano più richiami o pannelli Lab. Handoff Frontend residui:
   `frontend/e2e/live-kraken-lab.spec.ts` e
   `frontend/scripts/capture-demo-walkthrough.mjs` citavano il Lab rimosso;
   **chiuso il 2027-01-01 nella corsia `feat/frontend-ux-5.0`**: spec ritirato,
   script demo riscritto per Aegis (filtri) e Kraken (Deception, Analysis) via
   SSO reale, senza alcun blocco Lab.

   esistano più richiami o pannelli Lab. Handoff Frontend residui chiuso il
   2027-01-01: `frontend/e2e/live-kraken-lab.spec.ts` rimosso e sostituito da
   `frontend/e2e/live-kraken-pages.spec.ts` (`E2E_LIVE_KRAKEN_UI=1`);
   `frontend/scripts/capture-demo-walkthrough.mjs` non apre più il Lab e
   salva `19-kraken-deception.png` e `19b-kraken-analysis.png`. Il test live
   non è stato eseguito in questa sessione: resta da eseguire sul deploy reale.
7. **Test**: adeguare `frontend/e2e/kraken.spec.ts` e i test UI Kraken
   (`tests/unit/test_ui_k5.py`, `tests/unit/test_static_cpp.py`) al backend
   reale: un report C++ benigno deve mostrare
   `no_indicators_in_declared_checks` (non “not assessed”/`unknown`/`clean`);
   il report parziale deve mostrare `inconclusive` e motivazione; un file
   vuoto `.cpp` deve mostrare `unsupported`/`inconclusive`. Registrare come
   evidenza Frontend l'esito della suite isolata e del browser smoke sul
   branch riconciliato; non dichiarare chiusi i gate E2E suite/SSO/screen
   reader con questa sola riconciliazione.
8. **Backup status UI (se in perimetro Frontend)**: aggiungere un test che
   con `state=stale`/`failed`/`never_run`/`invalid` e `alert=true` mostri
   testo esplicito e non verde; con `state=ok` mostri età e ultimo successo;
   nessun segreto; preservare il comportamento in assenza del mount (il
   backend risponde `never_run`, che va mostrato come allarme e non nascosto).

## Aggiornamento 2027-01-01 (corsia Kraken)

- La pagina Analysis standalone ora espone il pulsante `Report` anche per i job
  `failed` con report strutturato (prima era visibile solo per `completed`) e
  mostra export JSON/Markdown del singolo report e confronto tra due job
  (`#analysis-export-json`, `#analysis-export-md`, `#analysis-compare-btn`,
  `#analysis-compare-dialog`). La riconciliazione Frontend deve preservare
  questi elementi e i contratti `kraken.analysis_export.v1` /
  `kraken.analysis_diff.v1` documentati in `docs/KRAKEN_STATIC_TRIAGE.md`.
- Sempre in Operations è presente il banner `#ops-backup-status`
  (`GET /api/v1/ops/backup-status`) con fail-closed: solo `state=ok`,
  `alert=false`, `status_file_present=true` usa il tono `ok`; `never_run`,
  `stale`, `failed`, `invalid`, risposte malformate o errori restano in allarme.
- Operations isola gli errori per pannello: `loadAll()` usa `Promise.allSettled`
  e mostra un riepilogo solo per fallimenti imprevisti; `runPanel()` e i catch
  usano `errorMessage()` (nessun accesso diretto a `error.message`), il filtro
  Samples passa da `runPanel('samples')` e i ricaricamenti dopo create/revoke
  non lasciano il pannello vuoto. Il test Node in `test_ui_k5.py` simula
  `/campaigns` 503 e `/backup-status` in errore, verifica che Sensors e
  telemetria carichino comunque e che Retry recuperi Campaigns.
- Analysis: filtri server-side `status` + `q` (form `#analysis-filter-form`, ricerca
  `#analysis-search`, select `#analysis-status-filter`, Clear; polling con
  `jobsRequestId`), export IOC CSV/STIX 2.1 (`#analysis-export-ioc-csv`,
  `#analysis-export-stix`), digest report da `GET .../integrity` mostrato in
  `#analysis-report-digest` con `#analysis-copy-digest` e verifica
  dell'header `X-Kraken-Report-SHA256` dopo il download (fail-closed:
  unverified / verifica manuale / mismatch). La riconciliazione Frontend deve
  preservare questi elementi e i contratti `kraken.analysis_integrity.v1`,
  `kraken.analysis_export.v1` e `kraken.analysis_diff.v1`.
- Analisi: checkbox fino a 10 job condivisi tra Compare (esattamente 2) e
  `#analysis-bundle-btn` (`Export bundle (n/10)`, messaggio `#analysis-bundle-msg`,
  `POST /api/v1/ops/analysis-jobs/export-bundle`, header
  `X-Kraken-Bundle-Manifest-SHA256`); filtri `#analysis-verdict-filter` e
  `#analysis-expiry-filter`; dialog con focus trap Tab/Shift+Tab, Escape/cancel
  e ripristino focus sull'opener. Preservare questi ID e il contratto
  `kraken.analysis_bundle.v1`.
- Analisi: deep link `?job=<id>` (push/replace/popstate, fallback fetch del
  dettaglio), paginazione 50 job con header `X-Total-Count`/`X-Page`/`X-Page-Size`
  (`#analysis-pagination`, `#analysis-page-info`, `#analysis-prev-page`,
  `#analysis-next-page`), retry separati `#analysis-capabilities-retry`,
  `#analysis-retention-retry`, `#analysis-jobs-retry`; startup
  `Promise.allSettled` per non oscurare i pannelli. Preservare ID e header.

## Cosa non è stato fatto qui

- Nessun file del branch `feat/frontend` è stato modificato o copiato; il
  2026-12-30 sono stati puliti solo file Kraken standalone (`app/templates`,
  `app/static/js`) senza toccare `frontend/**` né la logica Analysis. Il
  2026-12-31 in questa corsia sono stati aggiornati solo
  `frontend/src/components/pages/Kraken.tsx` e
  `frontend/scripts/kraken-attacker-view-e2e.cjs` per allineare
  sensor/context al contratto Brain; nessun altro file `frontend/**` né la
  logica Analysis sono stati toccati.
- Nessun merge/tag/push; nessuna verifica E2E suite Aegis+Kraken, SSO reale
  o screen reader (richiedono stack suite isolato/risorse non disponibili in
  questa corsia). Il frontend Aegis è verificato con harness Vite + API mock
  (20/20 check); lo smoke standalone Kraken è reale su stack disposable ma
  con VM high-interaction non disponibile sull'host (stato onesto verificato,
  ramo attivo solo unit con mock).
- La matrice gate resta in `docs/KRAKEN_CLAIM_MATRIX.md`.

## Aggiornamento 2027-01-01

- `frontend/src/components/pages/Kraken.tsx`: la nota di handoff dichiara che
  timeline sessione unificate e correlazione seriale VM candidata restano
  nella console Kraken, non nel frontend Aegis.
- `frontend/scripts/kraken-attacker-view-e2e.cjs`: nuovo check
  `kraken_ui_handoff_note`; override opzionali `E2E_OUT_JSON`/`E2E_ART_DIR`
  per salvare l'evidenza datata.
- Evidenza 2027-01-01 su Vite isolato 5200 + API mock: **exit 0, 21/21
  check**, 0 errori console/pagina; `npm run lint` exit 0 (0 errori, 6 warning
  preesistenti), `npm run build` (`tsc -b && vite build`) exit 0; raw
  `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2027-01-01.json`,
  screenshot `docs/benchmarks/5.0/raw/ui-2027-01-01/frontend_kraken_attacker_view.png`
  osservato (mostra la nota handoff e il pannello Attacker View).
- Limiti invariati: harness con API mockate su Vite dev, non contro stack
  Aegis/Brain reale né con SSO; niente screen reader; i dati operativi live e
  la correlazione VM candidata restano nella console standalone Kraken.
## Aggiornamento 2027-01-01 — endpoint backend operatore

- Nuovi endpoint backend per l'operatore: `GET /api/v1/events/credentials/summary` (`data:read`) e `GET /api/v1/export/sessions/{session_id}` (`events:export`, audit `export.session`); la timeline aggiunge `success` sugli item credenziale. Nessuna modifica frontend/UI in questa sessione; console standalone e Aegis non osservate.

## Aggiornamento 2027-01-01 — Deception: operator view, credenziali e export

- Dashboard: nuovo pannello `Operator View & Checks` (`#operator-view-panel`, `#operator-view-body`, reload) che chiama `GET /api/v1/ops/deception/operator-view` (`ops:read`), mostra i check con esito onesto, riepilogo estate, host e preview dei 9 sensori, con escaping HTML; non riceve password/AUTH esca.
- Pagina eventi: nuovo pannello `Credentials triage` (`#credentials-summary-panel`, `/api/v1/events/credentials/summary?limit=10`) con totali/per-sensore/top username e soli flag di presenza; nella dialog dettaglio c'è `Export redacted JSON` (`#export-session-btn`) che scarica `/api/v1/export/sessions/{session_id}`, gestisce 401/403/errore e non incorpora segreti nel DOM.
- Backend di riferimento: `/api/v1/ops/deception/operator-view` (`ops:read`), `/api/v1/ops/deception/estate` (solo `X-Internal-API-Key` per sync sensori), `/api/v1/events/credentials/summary` (`data:read`), `/api/v1/export/sessions/{id}` (`events:export`). La UI è coperta da marker statici e `node --check`; non è stata osservata in browser né con stack live in questa sessione.
