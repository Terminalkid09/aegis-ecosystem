# Kraken 5.0 — handoff Frontend (`feat/frontend` → `feat/kraken`)

Data: 2026-12-26 (aggiornamento triage C/C++ e pipeline sensori). Punta
Kraken verificata: `6e46d49` (pipeline sensori K3), `2de4200` (triage statico
C/C++), sopra `ebee3b2`/`f99df51` (backup status/RPO e restore fail-closed
`a2ab8a7`, drill failure-mode `91feab6`, regressione lockout VM `f99df51`;
precedenti `b57dca7`, `4bc30f5`, `ab68c66`; precedenti
`31a74f2`/`52698c3` docs-only). Documento di sola riconciliazione: questa
corsia Kraken **non copia né modifica** file del branch Frontend. Le
modifiche UI Frontend restano di proprietà Frontend/coordinatore e vanno
riconciliate sul branch Kraken senza regressioni del backend K4 già presente
qui.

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
- Native lab: `/lab/templates` e `/lab/status` espongono limiti aggiornati
  (500 eventi, 64 connessioni globali, 16 per listener, TTL 900 s, comandi/
  buffer, `max_http_head_seconds=3.0`) e `isolation` esplicito
  (`outbound=false`, `routing=false`, `process_isolation=false`,
  `guest_isolation=false`, `network_namespace_isolation=false`,
  `filesystem_isolation=false`, `host_process_access=false`,
  `shared_host_loopback=true`, `cpu_ram_storage_limits=false`, `reset`).
  `/lab/status` espone `connections_active/rejected`, `max_*`, `deadline` e
  `warning` aggiornato: simulazione in-process, nessuna guest isolation, non
  sostituto di sandbox VM high-interaction. Il pannello dashboard mostra già
  `data.warning`: preservare questo comportamento.
- Profili VM gestiti: `GET /api/v1/ops/analysis-capabilities` restituisce
  `managed_vm_profiles` (`runtime_implemented=false`, `host_ready`, `reasons`,
  `profiles.high_interaction/dynamic_analysis` con `status`/`reason`,
  `provisioning`, `egress_policy`, `fallback`) e, per l'engine `detonation`,
  `managed_vm_profile`, `managed_vm_status`, `managed_vm_reason`; `reason`
  dell'engine non configurato include il motivo VM e dichiara assenza di
  fallback. `analysis.html` aggiunge `<p id="analysis-managed-vm">` e
  `analysis.js::applyCapabilities` lo popola con `textContent` (nessun HTML
  injection). La riconciliazione Frontend deve mantenere questo elemento e non
  sostituirlo con un messaggio generico né riabilitare il sandbox come se il
  profilo VM fosse disponibile.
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

## Riconciliazione richiesta (Frontend/coordinatore)

1. **Base e conflitti**: riallineare il branch Frontend alla base Kraken
   corrente (che include K4, K5 chart tables, telemetria K3, fix lab/upload/
   backup) prima di applicare `731394f`; risolvere i conflitti su
   `analysis.js`, `operations.js`, `dashboard.js`, `events.js`, `sso.js` e
   template mantenendo le funzioni K4 esistenti.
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
6. **Contratti aggiornati 2026-12-26**: verificare i campi `managed_vm_profiles`
   e `isolation` sopra; un test UI deve controllare che, con
   `runtime_implemented=false`, sia visibile il motivo dei profili VM non
   disponibili e che il native lab dichiari `guest_isolation=false` e non sia
   presentato come VM sandbox. Lo stato `isolated` del lab non implica alcun
   isolamento guest.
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

## Cosa non è stato fatto qui

- Nessun file del branch `feat/frontend` è stato modificato o copiato.
- Nessun merge/tag/push; nessuna verifica E2E suite Aegis+Kraken, SSO reale
  o screen reader (richiedono stack suite isolato/risorse non disponibili in
  questa corsia).
- La matrice gate resta in `docs/KRAKEN_CLAIM_MATRIX.md`.
