# Kraken 5.0 — Triage statico file, qualità del report, CAPEv2 opzionale e fattibilità Aegis nel guest

## Aggiornamento 2027-01-01 (worktree `5.0/par-kraken-analysis`)

- **Export portabile del report (`GET /api/v1/ops/analysis-jobs/{job_id}/export?format=json|markdown`)**
  con permesso `data:read` (analyst/admin; viewer 403, anonimo 401) e audit
  `analysis_job.export`:

  - envelope JSON schema `kraken.analysis_export.v1` con metadati del job
    (id, SHA-256 campione, filename, size, stato, date) più `report` sanificato;
    i numeri non finiti diventano `null` e la profondità massima è 64;
  - integrità: `integrity.report_sha256` è lo SHA-256 del JSON canonico
    compatto (`json.dumps(..., sort_keys=True, separators=(',', ':'),
    ensure_ascii=False, allow_nan=False)`, UTF-8) e viene ripetuto
    nell'header `X-Kraken-Report-SHA256`; `Content-Disposition` usa solo il
    `job_id` sanitizzato (mai il filename utente), `X-Content-Type-Options:
    nosniff`, `Cache-Control: no-store`;
  - Markdown: metadati con escaping HTML/Markdown, riepilogo di stato/verdetto
    ibrido/limiti e report JSON in code fence più lungo di eventuali backtick
    contenuti; nessun binario o segreto;
  - fail-closed: job mancante 404; job cancellato, `queued`/`running`, senza
    report 409; report oltre `MAX_REPORT_EXPORT_BYTES` (8 MiB canonici) 413;
    un job `failed` con report strutturato è esportabile;
  - `MAX_REPORT_EXPORT_BYTES` (8 MiB) limita il JSON canonico; l'output
    finale (JSON pretty o Markdown) è a sua volta rifiutato con 413 oltre
    `2 × MAX_REPORT_EXPORT_BYTES` (16 MiB).
- **Confronto tra due analisi (`GET /api/v1/ops/analysis-jobs/{job_id}/compare/{other_job_id}`)**
  con permesso `data:read`; schema `kraken.analysis_diff.v1`:
  `same_sample` (SHA-256), `verdict`, `analysis_status`, `risk`, `hybrid`,
  `dynamic`, `static`, diff IOC per `ips`/`domains`/`urls`/`sha256`/`emails`,
  finding added/removed (static + Aegis), MITRE added/removed e `summary`;
  nessun report completo né campione viene restituito, solo viste limitate a
  200 elementi per lista. Stessi stati fail-closed (404/409) e messaggi 409 con
  il job colpevole.
- **UI (`analysis.html` / `analysis.js`)**: pulsanti `Export JSON` e
  `Export Markdown` nel dialog del report (download via `apiFetch` con token,
  filename da `Content-Disposition` ristretto a caratteri sicuri, messaggio di
  esito/errore in `#analysis-export-msg`); checkbox di selezione nelle righe e
  pulsante `Compare selected (n/2)` con dialog dedicato `#analysis-compare-dialog`
  (tabella variazioni, diff IOC/finding/MITRE, stato `changed/same` mai verde).
  I job `failed` con report strutturato mostrano ora il pulsante `Report`
  (prima era nascosto) e sono selezionabili per il confronto.
- **Test**: `tests/unit/test_analysis_export_diff.py` (9 test: digest,
  sanificazione non finiti/profondità/dimensione, Markdown/fence/escape,
  filename, diff completo e stabile, diff stesso campione, API export
  JSON/Markdown con 401/403/audit, stati 409/404/413 e job failed, API compare
  con 401/403/404/409 e contratto diff) più `test_ui_k5.py` (18 test, sorgente
  export/compare e fix Report per job failed). Suite mirata
  `test_analysis_export_diff.py`, `test_analysis_engines.py`,
  `test_file_analysis.py`, `test_static_cpp.py`, `test_ui_k5.py`,
  `test_analysis_race.py`, `test_kraken_security_hardening.py`: **71 passed**,
  13 warnings, 10.37 s; `ruff check` pulito; `node --check analysis.js` exit 0.
  Non provato in browser/E2E né con screen reader.

### Aggiornamento 2027-01-01 — filtri job, export IOC CSV/STIX 2.1, integrità export

- **Filtri e ricerca job (`GET /api/v1/ops/analysis-jobs`)** con permesso
  `data:read`: parametri opzionali `status` (`completed|failed|queued|running|
  deleted`), `q` (max 128, ricerca letterale case-insensitive su filename,
  SHA-256 e job_id; `%`/`_`/`\` sono escapati, niente wildcard), `offset` e
  `limit`. `X-Total-Count`/paginazione riflettono i filtri; stato non valido o
  `q` troppo lungo → 422. UI Analysis: form `#analysis-filter-form` con ricerca,
  select stato, Filter/Clear; polling e richieste concorrenti usano un contatore
  (`jobsRequestId`) per scartare risposte stale; stato vuoto distingue "no jobs"
  da "no match".
- **Export IOC (`?format=ioc-csv|stix`)** sullo stesso endpoint di export
  (`data:read`, audit `analysis_job.export` con format `ioc-csv`/`stix`, header
  `X-Kraken-Report-SHA256`, `nosniff`, `no-store`, limiti 8 MiB canonici e
  16 MiB output):

  - CSV RFC 4180 (`text/csv`, filename `...-iocs.csv`): colonne `kind,value,
    job_id,sample_sha256,report_sha256,exported_at`; valori con prefisso
    `= + - @ TAB CR` neutralizzati con apice per evitare formula injection;
    IOC deduplicati e limitati a 200 per tipo (fonte `_collect_iocs`).
  - STIX 2.1 (`application/stix+json`, filename `...stix.json`): bundle con
    `identity` Kraken, oggetto custom `x-kraken-analysis-export` (job, SHA-256
    campione/report, limiti, disclaimer) e `indicator` con pattern
    `ipv4-addr`/`ipv6-addr`, `domain-name`, `url`, `file:hashes.'SHA-256'`,
    `email-addr`; `indicator_types: ["unknown"]` (nessun claim di attività
    malicious); UUID deterministici UUIDv5; control character rimossi dai
    pattern e apici/backslash escapati. È una struttura STIX 2.1 non validata
    con una libreria/validator esterno; nessun campione o binario esportato.
- **Verifica integrità export**: `GET /api/v1/ops/analysis-jobs/{job_id}/integrity`
  (`data:read`, schema `kraken.analysis_integrity.v1`) restituisce algoritmo,
  canonicalizzazione, SHA-256 del report canonico e SHA-256 campione; stessi
  fail-closed 404/409/413/422 dell'export. UI: il dialog report mostra il
  digest (`#analysis-report-digest`) con pulsante `Copy digest`; dopo ogni
  export confronta l'header `X-Kraken-Report-SHA256` con il digest atteso e
  mostra esito esplicito: match verificato, header mancante/non valido (file
  non verificato), digest atteso non disponibile (verifica manuale) o mismatch
  (non fidarsi del file). Se si cambia report durante l'export, l'esito non
  viene attribuito al nuovo report. Copy clipboard via `navigator.clipboard`
  con messaggio di fallback se non disponibile.
- **UI**: pulsanti `Export IOC CSV` e `Export STIX 2.1` nel dialog report;
  filtri e ricerca job; digest visibile/copiabile. Test: `test_analysis_
  export_diff.py` 11 test (CSV/STIX/escape/formula injection/determinismo,
  API IOC/STIX/integrity con 401/403/404/409/413/audit), `test_analysis_
  jobs_filter.py` 2 test (filtri stato/testo/SHA/job_id, escape LIKE,
  paginazione, 401/403/422), `test_ui_k5.py` 20 test (sorgente + harness Node
  per `exportIntegrityText`, `digestLooksValid`, `analysisJobQuery`). Suite
  mirata (`test_analysis_export_diff`, `test_analysis_jobs_filter`,
  `test_analysis_engines`, `test_file_analysis`, `test_static_cpp`,
  `test_ui_k5`, `test_analysis_race`, `test_kraken_security_hardening`):
  **77 passed**, 13 warnings, 16.28 s; `ruff check` pulito; `node --check
  analysis.js` exit 0. Non provato in browser/E2E né con screen reader; nessun
  validatore STIX esterno eseguito.

### Aggiornamento 2027-01-01 — bundle ZIP, filtri verdetto/scadenza, accessibilità dialog

- **Bundle ZIP multi-report (`POST /api/v1/ops/analysis-jobs/export-bundle`)**
  con permesso `data:read` e body `{"job_ids": [...]}` (2–10 ID univoci,
  non vuoti, max 120 caratteri; 422 su duplicati/limiti/body invalido):
  restituisce `application/zip` deterministico (timestamp ZIP fisso, entry in
  ordine richiesto) con `manifest.json` schema `kraken.analysis_bundle.v1`
  (job, entry, `report_sha256` per report, limiti, nessun campione) e un
  envelope JSON `kraken.analysis_export.v1` per job; filename
  `kraken-analysis-bundle-<12 hex manifest>.zip`; header
  `X-Kraken-Bundle-Manifest-SHA256`, `X-Kraken-Bundle-Count`, `nosniff`,
  `no-store`; audit `analysis_job.export_bundle` con `job_ids`, `manifest_sha256`
  e digest per report. Fail-closed: job mancante 404; `deleted`/`queued`/`running`
  o report vuoto 409; bundle oltre `MAX_BUNDLE_EXPORT_BYTES` (32 MiB) 413;
  job `failed` con report strutturato ammesso. UI: checkbox selezionabili fino
  a 10 (Compare resta esattamente 2, Export bundle abilitato da 2 a 10),
  pulsante `#analysis-bundle-btn`, messaggio `#analysis-bundle-msg`,
  validazione header manifest e download blob; `Select up to 10...` se si
  tenta l'undicesimo.
- **Filtri verdetto e scadenza** su `GET /api/v1/ops/analysis-jobs`: `verdict`
  (enum `malicious|suspicious|clean|benign|unknown|indicators_observed|
  no_indicators_in_declared_checks|inconclusive`) calcolato con `report_verdict`
  sulle righe già filtrate da status/q/expiry, con tetto di scansione 5000
  (oltre → 422 "too broad"); `expiry` (`active|soon|expired`) derivato da
  `created_at + FILE_ANALYSIS_RETENTION_DAYS` (scadenza ≤7 giorni per `soon`,
  sempre non scaduto); header paginazione e totale riflettono i filtri. UI:
  select `#analysis-verdict-filter` e `#analysis-expiry-filter` inclusi nella
  query e nel Clear; harness Node copre `analysisJobQuery` con tutti e 4 i
  parametri.
- **Accessibilità dialog Analysis/Compare**: `dialog` con `tabindex="-1"`,
  `openAnalysisDialog`/`closeAnalysisDialog`/`initAnalysisDialog`,
  `dialogFocusable`, `dialogOpeners` WeakMap; focus iniziale sul dialog per
  annunciare `aria-labelledby`; Tab/Shift+Tab confinati tra i controlli con
  wrap; Escape e `cancel` chiudono; `close` e chiusura esplicita ripristinano
  il focus sull'opener (pulsante Report o Compare). Test Node simulano dialog,
  focus e eventi verificando wrap, Escape, cancel e ritorno focus.
- **Test**: `test_analysis_export_diff.py` 13 test (bundle deterministico,
  manifest, zip, limiti, API bundle 401/403/404/409/413/422/audit, ecc.),
  `test_analysis_jobs_filter.py` 3 (verdetto, scadenza, scan cap, filtri
  esistenti), `test_ui_k5.py` 21 (bundle, a11y dialog, query filtri, harness
  Node). Focused 37 passed (8.22 s); suite mirata **81 passed**, 13 warnings,
  16.60 s; `ruff check` pulito; `node --check analysis.js` exit 0. Non
  provato in browser/E2E né con screen reader; validatore ZIP/STIX esterno non
  usato.

### Aggiornamento 2027-01-01 — deep link report, paginazione job, retry indipendenti

- **Deep link report `?job=<id>`**: `linkedJobId`, `syncJobParam`,
  `clearJobParam`, `openLinkedReport`; il click su Report aggiorna la URL con
  `history.pushState` (preserva altri parametri/hash); chiusura, Escape e cancel
  rimuovono `job` con `replaceState`; `popstate` riapre il report collegato o
  chiude il dialog. Se il job non è nella pagina corrente viene letto con
  `GET /analysis-jobs/{job_id}` e si apre solo se `completed`/`failed` con
  report non vuoto; altrimenti errore `Could not open linked report: ...`.
  La lista non viene duplicata e l'opener nullo è gestito da
  `openAnalysisDialog`.
- **Paginazione lista Analysis**: `JOBS_PAGE_SIZE=50`,
  `analysisJobListPath(page)` aggiunge `limit=50&offset=...` alla query filtri;
  `analysisApiWithMeta` legge `X-Total-Count`, `X-Page`, `X-Page-Size`;
  `#analysis-pagination` con `#analysis-page-info`, `#analysis-prev-page`,
  `#analysis-next-page`; il contatore mostra il totale filtrato; una pagina
  oltre il massimo (es. ultima riga cancellata) viene riportata all'ultima
  pagina valida; filter/clear/upload riportano a pagina 1, refresh/poll
  restano sulla pagina corrente; la selezione Compare/Bundle resta limitata
  alle righe visibili. `analysisJobQuery` resta solo filtri (test invariati).
- **Retry indipendenti Analysis**: `#analysis-capabilities-retry` (visibile
  su errore, nascosto su successo, ripulisce il proprio messaggio e abilita
  Submit solo a capabilities caricate), `#analysis-retention-retry` (default
  nascosto, visibile su errore, banner warn), `#analysis-jobs-retry`
  (visibile su errore lista, nascosto su successo); avvio con
  `Promise.allSettled([loadCapabilities(), loadJobs(true), loadRetentionSummary()])`
  così un pannello in errore non blocca gli altri; il deep link si apre dopo
  il settle.
- **Test**: `test_ui_k5.py` 22 test; nuovo
  `test_analysis_ui_deep_link_pagination_and_independent_retries` con harness
  Node per `analysisJobListPath`/`renderPagination` (incl. `100%`),
  `syncJobParam`/`clearJobParam`/`linkedJobId`, `openLinkedReport`
  (cache/fetch/queued/errore/dialogo già aperto), `loadJobs` (errore→retry,
  clamp pagina, retry nascosto), `loadCapabilities`/`loadRetentionSummary`
  (fail→retry→success). Suite mirata **82 passed**, 13 warnings, 15.82 s;
  `ruff check` pulito; `node --check app/static/js/analysis.js` exit 0;
  `bash scripts/ws_check.sh d` e `git diff --check` exit 0. Non provato in
  browser/E2E né con screen reader; `popstate`/history nativo non eseguito in
  browser.

## Aggiornamento verifica 2026-12-31 (worktree `5.0/par-kraken-analysis`, engine `k5.0-bounded`)

- **Metodologia di rischio v2** (`kraken-static-evidence-v2`, versione `2.0`):
  formula `min(100, sum(peso massimo per regola distinta) + min(15, max(0, categorie_distinte - 1) * 5) + min(10, max(ioc_count, network_count) * 2))`.
  Pesi severità invariati (`critical=40`, `high=25`, `medium=10`, `low=4`),
  bonus multi-segnale per categorie distinte (5 per categoria oltre la prima,
  tetto 15) e letterali di rete/IOC (2 ciascuno, tetto 10). Fasce
  sperimentali: `low` 1–24, `moderate` 25–49, `high` 50–74, `critical` 75–100.
  Ogni `risk` include `band`, `explanation` (lista di righe leggibili),
  `contributors` con `category_spread_bonus`/`network_or_ioc_literals`; ogni
  report top-level (incluso `make_error_report`) include `risk_band`; ogni
  finding include `explanation` dalla mappa regola/categoria. Senza indicatori
  resta `status=not_assessed`, `score=null`, nessun 0 "sicuro".
- **Statico = analisi di codice e contenuto, non solo hash**: il motore non
  esegue lookup di reputazione hash (`hash_lookup_performed=false` nel
  benchmark). Il benchmark 2026-12-31 registra 26 check distinti eseguiti
  (`format_detection`, `language_detection`, `language_structure_scan`,
  `risky_api_scan`, `string_literal_scan`, `structured_rule_scan`,
  `pe_header_parse`/`pe_section_scan`/`pe_import_scan`/`strings_ioc_extract`,
  `elf_*`, `macho_*`, `pdf_object_scan`/`pdf_keyword_scan`/`pdf_structure_parse`,
  `7z_header_verify`, `archive_safety_checks`, `container_structure_scan`,
  `member_format_triage`, `eicar_test_string_scan`, ...). Regole codice
  aggiunte/estese per Python, JS/TS, shell, PowerShell, HTML, batch e sorgenti
  C (`privilege_api`, `process_enumeration`, `credential_access` inclusi).
- **Meno falsi positivi su PE e stringhe binarie**: le regole import PE a
  bassa specificità (`privilege_api`, `debugger_or_vm_check`,
  `process_enumeration`) sono emesse solo se corroborate da un altro finding
  import forte o da import ripetuti nella stessa regola; `GetTickCount` e
  `QueryPerformanceCounter` non sono più indicatori da soli. Lo scan binario
  scarta `*.pdb`, suffissi CamelCase da manifest (es.
  `Microsoft.Windows.Filesystem.WhoAmI`) e quadruple versione tipo `5.1.0.0`
  (ultimi due ottetti `.0.0`, primo ottetto `0`). `whoami.exe` di sistema
  risulta `no_indicators_in_declared_checks`.
- **Cartelle e archivi**: `archive.folder_tree` (schema
  `kraken.archive_tree.v1`) con `root` (verdict, files, bytes, rules,
  `members_deep_scanned`, `members_limited`, `max_member_score`), `folders`,
  `files`, `limits`. Deep triage bounded per massimo 8 membri ≤ 256 KiB
  (sorgenti/strutturati/PE/ELF/Mach-O/PDF/OLE): i finding dei membri sono
  uniti a quelli dell'archivio con provenance `archive_path`/`member`; check
  `member_format_triage`; `archive.member_deep_analyses` e
  `archive.max_member_score`. ZIP/TAR/GZ sono trattati come albero cartella
  (cartelle sintetizzate dal path), visibile anche in UI.
- **7z**: nuovo parser header non compresso (kHeader 0x01,
  FilesInfo/Name/WinAttrib/EmptyStream/EmptyFile, StreamsInfo) con entry,
  traversal e flag; header encoded (0x17) resta non decodificato con motivo
  esplicito. Nessun archivio 7z reale disponibile su questo host per un test
  end-to-end (solo fixture header sintetica).
- **EICAR**: finding `eicar_test_string` (categoria `test_artifact`,
  severità `medium`, peso 10) e check `eicar_test_string_scan`; il campione
  EICAR standard è rilevato senza eseguire nulla (`indicators_observed`,
  score 10, band `low`).
- **UI** (`app/static/js/analysis.js`): mostra `risk.band`, lista
  `risk.explanation`, `finding.explanation` e albero cartella da
  `archive.folder_tree` (verdetto radice, cartelle, file, deep-scan).
- **Dinamico e benchmark**: `normalize_cape_report` arricchito (signature,
  malscore, `score_methodology`, `verdict_reason`, `explanation`, `limits`,
  `machine_status`, `duration_s`, command line da `processtree`, evidenze per
  processo/behavior); adapter CAPEv2 1.1 con retry sui poll di stato
  transitori; benchmark live 2026-12-31 in
  `docs/benchmarks/5.0/kraken-file-analysis.md` e raw in
  `docs/benchmarks/5.0/raw/file-analysis-2026-12-31/`.
- **Verifica 2026-12-31**: `test_static_formats.py` **69 passed**,
  `test_static_cpp.py` 21 passed, suite mirata (static_formats, static_cpp,
  file_analysis, analysis_engines, upload_limits, cape_adapter,
  detonation_cape, ui_k5) verde; benchmark statico 28 campioni (14 sospetti,
  9 benigni, 1 EICAR, 4 non etichettati) con 0 falsi negativi e 0 falsi
  positivi sul corpus sintetico autolabeled; dettaglio e numeri live nella doc
  di benchmark.

## Aggiornamento verifica 2026-12-30 (worktree `5.0/par-kraken-analysis`, engine `k5.0-bounded`)

- Motore `kraken-static` portato a **`k5.0-bounded`**; `RISK_METHODOLOGY_VERSION`
  resta `1.0` con formula esplicita in `risk_methodology.formula`. Il processo
  Kraken resta senza esecuzione, compilazione, rendering o estrazione su disco:
  `executed_in_web_process=false` in ogni report, anche di errore.
- Nuove dipendenze statiche in `requirements.txt` (tutte pure Python, nessuna
  esecuzione di codice campione): `pypdf==7.4.2`, `olefile==0.47`,
  `rarfile==4.5`, `defusedxml==0.7.1`; PyYAML era gia' presente. Mach-O e' un
  parser `struct` interno. `py7zr`/`pybcj` non sono installabili su Python 3.15
  Windows senza MSVC: 7z resta a verifica header/CRC/bounds + stringhe.
- Copertura nuovi formati (dettaglio nella matrice §4):
  - **completi** se entro i limiti: JSON, YAML, XML, CSS, SQL, batch, config;
    Mach-O 32/64/fat; PDF; OLE (CFB); OOXML (`.docx/.xlsx/.pptx/.docm`)
    con rilevamento `vbaProject.bin`; gzip/bzip2/xz single-stream o TAR se il
    payload decompresso viene scansito entro i limiti.
  - **partial solo stringhe/IOC**: 7z (header/CRC/bounds), RAR (header,
    metadati, traversal, cifratura), binario generico.
  - **unsupported**: file vuoto.
  - Non eseguiti per scelta: decompressione entry 7z/RAR, disassemblaggio,
    decompilazione, preprocessore C/C++, rendering PDF, esecuzione macro,
    esecuzione o emulazione del campione.
- Limiti dimensionali: upload `FILE_ANALYSIS_MAX_BYTES=64 MiB` (limite API,
  nginx `65m`); sorgenti 2 MiB/20.000 righe/2 s; stringhe binarie 8 MiB/2 s;
  PDF 8 MiB/200 pagine/5 s; OLE 16 MiB/200 stream; strutturati 10.000 nodi/
  profondita' 64/50 alias; archivi 200 entry/8 MiB per membro/32 MiB espansi/
  profondita' 2/rapporto 100/2 s; Mach-O 256 load command, 200 librerie,
  64 segmenti; 7z/RAR 200 entry; massimo 100 finding, 20.000 stringhe,
  2.000 letterali ispezionati, scansione IOC 8 MiB.
- Calcolo del risultato: il rischio sperimentale usa
  `raw = sum(peso massimo per regola distinta) + min(10, max(ioc_count, network_count) * 2)`
  e `score = min(100, raw)` (critical 40, high 25, medium 10, low 4; tutte le
  regole distinte, non solo le prime 20). Ogni report include `formula`,
  `raw_score`, `capped`, `contributors` e `verdict_reason` con i primi 3
  finding (`descrizione`, severita', riga). Senza indicatori il rischio e'
  `not_assessed` con `score=null`, mai 0. I report nuovi non usano mai
  `unknown`: usano `indicators_observed`, `no_indicators_in_declared_checks`
  o `inconclusive`. La UI mostra `summary.statement`, descrizione dei finding,
  formula/raw/capped e spiega i report legacy senza verdetto
  (`Not assessed (legacy/missing verdict)`) invece di mostrare un `unknown`
  opaco.
- Evidenza live CAPE 2026-12-30 (guest Windows 11 Evaluation gratuito gia'
  esistente, nessun pagamento): task #5 `reported`, adapter `completed`,
  `provenance=detonation:cape:5`, `verdict=suspicious`, `score=46`
  (`malscore` 4.6), 3 processi (`cmd.exe` 8832 -> `cmd.exe` 6740 ->
  `HOSTNAME.EXE` 2840), 7 signature, report SHA-bound; la VM ha poi colpito
  l'hard timeout CAPE di 320 s (agente non responsivo), quindi
  `info.machine.status=failed`: limite registrato, non nascosto. Dettaglio in
  `docs/benchmarks/5.0/raw/cape-live-2026-12-30/README.md`.
- Verifica 2026-12-30: `tests/unit/test_static_formats.py` **62 passed**;
  suite mirata (static_formats, static_cpp, file_analysis, analysis_engines,
  upload_limits, cape_adapter, detonation_cape, ui_k5) verde; fixtures 64;
  pacchetti `.deb` (`aegis`, `kraken`, `aegis-suite`) e MSI Kraken
  `kraken-server-5.0.0-x64.msi` costruiti in locale (unsigned, nessuna
  installazione pulita eseguita); smoke browser Edge/Playwright **10/10 check**
  passato su stack standalone isolato con cleanup pulito; guest Windows nativo
  resta BLOCKED; clean install/upgrade/join non eseguiti.

## Aggiornamento verifica 2026-12-29 (worktree `5.0/par-kraken-analysis`, base `7383012`)

- Motore invariato `kraken-static` `k4.2-bounded` (solo standard library,
  bounded, nessuna compilazione/esecuzione/estrazione su disco). Ogni report
  top-level di `analyze_sample` e `_error_analysis_report` include ora
  `executed_in_web_process: false`; `execution` e `compilation` restano
  `skipped` in coverage/capability.
- Test aggiunti in `tests/unit/test_static_formats.py`: bzip2/xz malformati e
  compression bomb (limite/ratio, `bomb_suspected`, nessun `clean`/`safe`/
  `unknown`), tar con limite entry/malformato/limite membro, 7z/RAR/PDF/OLE
  corrotti e annidati in ZIP con output esplicito (status/parser/limits/
  next_step, nessun verdetto opaco). `test_static_cpp.py` conferma
  `executed_in_web_process=false` per C/C++ benigno (calcolatrice), malformato
  e con indicatori sintetici. `test_static_formats.py` 45 test,
  `test_static_cpp.py` 21 test: tutti verdi il 2026-12-29 (Python 3.15.2).
- Distinzione esplicita dei tre livelli:
  - **Triage statico Kraken**: analisi locale bounded nel processo Kraken,
    senza esecuzione/compilazione; produce `analysis_status`, giudizio tecnico
    (`indicators_observed` / `no_indicators_in_declared_checks` /
    `inconclusive`), coverage, limiti e `risk.status=not_assessed` (o score
    sperimentale); non e' un verdetto antivirus e non dice mai `clean`/`safe`.
  - **Osservazione sensori Aegis/Kraken**: eventi, comandi e credenziali
    catturati dai sensori/honeypot (es. RDP `emulated-banner` vs xrdp reale) e
    timeline di sessione; non e' analisi statica del file ne' detonazione.
  - **Detonazione CAPEv2**: esecuzione del campione in guest isolato esterno,
    opzionale e configurabile via `CAPE_URL`; su questo host e' **BLOCKED**
    (host KVM/guest/snapshot assenti), con adapter/worker verificati solo con
    server HTTP locale/mock. Nessun fallback silenzioso a static/clean.
- `docs/KRAKEN_DETONATION.md` e `docs/KRAKEN_CLAIM_MATRIX.md` sono aggiornati
  nella stessa data; le parti storiche 2026-12-19/20 restano marcate come
  storiche. La base `7383012` include la rimozione di ReportLab/Pillow
  (`648a4dd`).

Data (versione storica del documento): 2026-12-27. Branch locale: `5.0/kraken-file-analysis`, base
`79ff4593d393d8bd286948bd081624b6aba55e50` (`origin/feat/kraken`). Questo
documento è l'unico documento dedicato di questa corsia e descrive il codice
presente in `services/kraken/app/services/static_triage.py` e
`services/kraken/app/services/file_analysis.py`. La UI, i router condivisi, i
contratti globali, `aegis_ingest.py`, `detonation.py`, Compose e workflow non
sono stati modificati.

## 1. Confini e garanzie

- Il motore statico è `kraken-static`, engine `k5.0-bounded`; il core
  `static_triage.py` usa la standard library (`bz2`, `io`, `json`, `lzma`,
  `math`, `struct`, `tarfile`, `zipfile`, `zlib`, `re`, `bisect`, `hashlib`,
  `time`, `typing`). I parser specifici sono in `static_formats_extra.py` e
  usano `pypdf`, `olefile`, `rarfile`, `defusedxml`, PyYAML, `configparser`;
  nessuna libreria esegue il campione.
- Il processo Kraken non compila, non esegue, non renderizza e non estrae su
  disco il campione. Gli archivi vengono letti e decompressi in memoria con
  limiti espliciti. `execution`, `compilation`, `preprocessor_expansion`,
  `extraction`, `disassembly` e `rendering` sono dichiarati come `skipped`.
- Il triage è locale e bounded; un errore inatteso del motore produce un
  report strutturato `status="error"`, `verdict="inconclusive"`, job `failed`
  e report conservato.
- Kraken resta utilizzabile senza CAPEv2 e senza Aegis. L'assenza o il guasto
  di un detonatore esterno produce un blocco `detonation` con motivo e lascia
  intatto il report statico.
- Questo motore non è un antivirus e non promette copertura universale né
  parità con un servizio multi-engine. La matrice sotto descrive esattamente
  ciò che il codice controlla.

## 2. Stato, giudizio, confidenza e rischio

Quattro concetti restano separati e testati:

| Concetto | Campo | Valori |
|---|---|---|
| Stato dell'analisi | `analysis_status` / `static_triage.status` | `complete`, `partial`, `unsupported`, `error` |
| Giudizio tecnico | `verdict` / `static_triage.verdict` | `indicators_observed`, `no_indicators_in_declared_checks`, `inconclusive` |
| Confidenza | `confidence` | `low`, `medium`, `high`, con `confidence_reason` |
| Rischio | `risk.status` / `risk_score` | `scored` con intero 0–100, oppure `not_assessed` con `score=null` |

Regole:

- `no_indicators_in_declared_checks` significa solo che i controlli dichiarati
  non hanno trovato indicatori; non è un verdetto benigno. Il testo del
  giudizio e `next_step` vietano di trattarlo come benigno.
- `partial`, `unsupported`, `error` senza indicatori danno `inconclusive` e
  `risk.status="not_assessed"` con `score=null`; non viene mai mostrato 0 come
  se fosse un punteggio rassicurante.
- Lo score compare solo con almeno un'evidenza osservata (finding o
  letterale di rete/IOC) ed è `experimental`, `labeled_corpus=false`,
  `not_antivirus_verdict=true`.
- `clean`, `safe`, `benign` e `unknown` non sono valori del giudizio. Un
  campione senza indicatori può comunque essere `partial` o `unsupported`.

## 3. Rilevamento del tipo: contenuto prima dell'estensione

`detect_file_type(raw, filename)` esamina magic bytes e contenuto prima
dell'estensione:

- `MZ` con header `PE\0\0` valido (o estensione PE su file binario) → `pe`;
  `\x7fELF` → `elf`; `PK\x03\x04`/`PK\x05\x06`/`PK\x07\x08` → `zip`;
  `\x1f\x8b` → `gzip`; `BZh` → `bzip2`; `\xfd7zXZ\x00` → `xz`;
  `7z\xbc\xaf'\x1c` → `7z`; `Rar!` → `rar`; `%PDF-` → `pdf`;
  `d0 cf 11 e0 a1 b1 1a e1` → `ole`; header tar a offset 257 → `tar`.
- Per testo non UTF-16: shebang, dichiarazione HTML/XML, JSON, YAML, CSS,
  SQL, batch, config e marker sorgente C/C++/Python/JavaScript/TypeScript/
  shell/PowerShell vengono riconosciuti dal contenuto. Un'estensione
  dichiarata coerente viene preservata (per esempio `.ts` resta
  `source_typescript`; `.cpp`/`.cc`/`.cxx` restano C++).
- Un file `.txt` con contenuto Python, PE, ELF, HTML, shell o PowerShell
  viene classificato dal contenuto; un file UTF-16 con estensione sorgente
  resta nel percorso sorgente per spiegare la codifica malformata.
- Estensioni note per sorgenti, testo, archivi, PDF, OLE e PE sono fallback
  solo quando il contenuto non è decisivo. File testuali generici senza
  marker diventano `text`; il resto diventa `binary`.

## 4. Matrice di copertura

`static_triage.capability_summary()` espone questa matrice in forma
macchina; `GET /api/v1/ops/analysis-capabilities` (endpoint esistente) la
restituisce in `engines[kraken].coverage` con `formats` (campi `format`,
`status`, `fields`, `checks`, `limits`, `tests`), `engine`, `complete`
(`text`, sorgenti e strutturati, `pe`, `elf`, `macho`, `pdf`, `ole`, `zip`,
`tar`, `gzip`, `bzip2`, `xz`), `partial_strings_only` (`7z`, `binary`,
`rar`), `unsupported` (`empty`), `checks`, `skipped`, `limits`,
`risk_methodology` (con `formula`), `statuses`, `judgments`, `verdict_note`.

| Formato | Stato k5.0 | Parser | Controlli principali | Limiti |
|---|---|---|---|---|
| Testo, C/C++ e script/sorgenti | `supported` | specifico | struttura, API rischiose, stringhe/IOC, finding | 2 MiB, 20.000 righe, 2 s |
| JSON, YAML, XML, CSS, SQL, batch, config | `supported` | specifico (`kind=specific`) | struttura bounded, nodi/alias, DTD/entity bloccati in XML, pattern rischiosi, stringhe/IOC | 10.000 nodi, profondità 64, 50 alias, stessi limiti sorgente |
| PE / ELF | `supported` | specifico | header, sezioni/segmenti, import, W^X, stringhe/IOC | 96 sezioni, 64 segmenti, 300 import, 8 MiB IOC |
| Mach-O 32/64/fat | `supported` | specifico | header, magic/endianness, load command, segmenti, librerie, rpath, W^X, code signature, stringhe/IOC | 256 load command, 200 librerie, 64 segmenti, 8 MiB IOC |
| PDF | `supported` | specifico (`pypdf` + token/string scan) | pagina/struttura bounded, JavaScript, OpenAction, embedded file, stringhe/IOC | 8 MiB, 200 pagine, 5 s, nessun rendering/esecuzione |
| OLE (CFB) | `supported` | specifico (`olefile`) | stream, nomi VBA/sospetti, embedded object, macro, stringhe/IOC | 16 MiB, 200 stream, nessuna esecuzione macro |
| ZIP (incluso OOXML) | `supported` | specifico in memoria | elenco entry, CRC/ratio/traversal/symlink/cifratura/annidamento; per OOXML rileva `vbaProject.bin` (finding `ooxml_macro_present`) | 200 entry, 8 MiB/membro, 32 MiB espansi, profondità 2, ratio 100, 2 s |
| TAR / gzip / bzip2 / xz | `supported` se completo nei limiti | specifico in memoria | payload singolo o TAR interno, IOC/stringhe, bombe/malformati | stessi limiti archivio; bombe/limiti restano `partial` |
| 7z | `partial` (solo stringhe/IOC) | header + scansione | magic/header, CRC, bounds, stringhe/IOC | 200 entry; decompressione entry non disponibile (`py7zr` non installabile qui) |
| RAR | `partial` (solo stringhe/IOC) | header + scansione | metadati, traversal, cifratura, stringhe/IOC | 200 entry; contenuto compresso non decodificato |
| Binario generico | `partial` (solo stringhe/IOC) | generico | tipo, stringhe/IOC | 8 MiB scansione IOC, 2 s |
| File vuoto | `unsupported` | nessuno | solo `format_detection` | nessun contenuto |

La tabella precedente (storica 2026-12-29) resta sotto come riferimento;
in caso di difformità vale questa matrice `k5.0-bounded` e il campo
`engine` restituito dall'API.

> Nota: la matrice storica 2026-12-29 (JSON/XML/YAML/CSS/SQL/batch/config
> `partial` generico; PDF/OLE/7z/RAR `partial`; gzip/bzip2/xz `partial`)
> e' superata dalla matrice `k5.0-bounded` sopra. La fonte autorevole in
> esecuzione e' `static_triage.capability_summary()` / `GET /api/v1/ops/analysis-capabilities`.
> I 7z/RAR non vengono decompressi (solo header/metadati + stringhe/IOC);
> PDF/OLE/OOXML sono parsati strutturalmente senza rendering/esecuzione;
> nessun formato assente dal repository e' dichiarato coperto.

## 5. Sorgenti: specifico, generico e malformato

- Il parser C/C++ è lineare: maschera commenti `//`, `/* */`, stringhe,
  caratteri, escape, continuazioni di riga e raw string C++
  `R"delim(...)delim"`; estrae include, riferimenti, funzioni, classi,
  finding con `line`, `column`, `offset`, `end_offset`, `evidence` (massimo
  240 caratteri), `source` e `provenance` con `kind="observed"`.
- I parser Python/JavaScript/TypeScript/shell/PowerShell/HTML sono
  specifici per il linguaggio dichiarato: riconoscono struttura bounded e
  pattern/API rischiosi; non eseguono il codice né risolvono import o
  dipendenze. HTML riporta script inline, event handler e link
  `javascript:`, senza rendering.
- JSON/XML/YAML/CSS/SQL/batch/config hanno ora parser **specifici** in
  `static_formats_extra.py`: JSON/YAML contano nodi/profondità/alias in modo
  bounded, XML blocca DTD/entity con finding `xml_doctype_or_entity`
  (`defusedxml`), CSS/SQL/batch/config estraggono struttura e pattern
  rischiosi; `parser.kind="specific"`, stato `complete` se entro i limiti,
  `partial`/`inconclusive` su troncamento o malformazione. I finding e le
  stringhe/IOC restano visibili con descrizione.
- Un file malformato (per esempio C++/Python non chiuso) produce
  `partial`/`inconclusive` con `structure.malformed`, motivo e `next_step`
  che vieta di trattarlo come benigno. Il troncamento per byte, righe,
  output o timeout produce `partial` con motivo esplicito; il check
  `time_budget` viene marcato `limit` quando scatta il timeout.
- Per i sorgenti, domini come `calc.add` non vengono scambiati per IOC:
  `analyze_sample` filtra i domini ai soli letterali di rete trovati dal
  triage; questo evita falsi positivi nelle calcolatrici C/C++.

## 6. Archivi in memoria e sicurezza

Limiti applicati a ZIP, TAR e contenitori `gzip`/`bzip2`/`xz`:

| Limite | Valore |
|---|---|
| Entry massime | 200 |
| Profondità annidamento | 2 |
| Archivi annidati massimi | 20 |
| Dimensione massima per membro | 8 MiB |
| Dimensione espansa totale | 32 MiB |
| Rapporto di compressione | 100.0, controllato da 16 KiB in su |
| Budget di tempo archivio | 2.0 s |
| Finding massimi | 100 |
| Stringhe/letterali | 20.000 stringhe, 2.000 letterali ispezionati |
| Scansione IOC | 8 MiB |

Comportamento verificato dalle fixture e dai test:

- **Path traversal** (`../escape.txt`, path assoluti, drive/backslash):
  segnalato come `archive_path_traversal`, entry marcata `traversal=true` e
  `unsafe=true`. Il contenuto regolare viene ispezionato in memoria per
  estrarre IOC, ma non viene mai scritto su disco; il test verifica che
  nessun file `escape.txt` compaia nella directory di lavoro o nella
  directory superiore.
- **Symlink e file speciali**: segnalati (`archive_symlink`/tipo speciale);
  il target non viene seguito e il membro non viene analizzato come file
  regolare.
- **Zip bomb / ratio**: il rapporto supera 100 su un membro abbastanza
  grande → finding `archive_compression_ratio`, `bomb_suspected=true`,
  stato `partial`; il contenuto eccedente non viene decompresso oltre il
  budget. Le fixture `zip_bomb_ratio` e `gzip_bomb_ratio` coprono il caso.
- **Annidamento**: un archivio dentro un archivio viene aperto in memoria
  fino alla profondità 2 e conteggiato; oltre i limiti di profondità,
  numero di archivini annidati o budget temporale si ottiene `partial` con
  motivo tipizzato, senza finding inventati. `nested_zip` e
  `nested_zip_depth_limit` coprono entrambi i casi.
- **Encrypted archive**: ZIP cifrato → `partial`/`inconclusive`, campo
  `encrypted_entries > 0`, motivo "encrypted", nessun finding e nessun
  contenuto analizzato come se fosse in chiaro.
- **Limiti di entry/membro/espansione/tempo**: entry count oltre 200,
  membro oltre 8 MiB, espansione oltre 32 MiB, timeout 2 s o numero di
  archivi annidati oltre il limite → `partial`/`inconclusive`, nessun
  finding, `risk=not_assessed`, motivo tipizzato in `archive.reasons` e in
  `verdict_reason`/`next_step`. I test monkeypatchano i limiti per
  verificare ogni soglia senza creare file enormi.
- **File corrotti/malformati** (ZIP, TAR, GZIP): `partial`/`inconclusive`,
  `archive.malformed` o motivo, nessun finding, `risk=not_assessed`, con
  `next_step`. I contenitori gzip/bzip2/xz non-TAR sono `complete` quando il
  payload single-stream viene decompresso e scansito entro i limiti
  (incluso riconoscimento TAR interno); bombe, cifratura e limiti restano
  `partial`/`inconclusive`.
- **PDF/OLE/7z/RAR/OOXML**: PDF e OLE sono parsati in modo strutturale
  bounded (`pypdf`/`olefile`) senza rendering né esecuzione; i file OOXML
  dentro ZIP producono `archive.container.ooxml` e, se presente
  `vbaProject.bin`, finding `ooxml_macro_present` high. 7z e RAR verificano
  header/CRC/bounds/metadati ma non decodificano le entry; nessun byte viene
  scritto su disco.
- `archive.extracted_to_disk` è sempre `false`; le fixture verificate non
  lasciano artefatti nella directory di lavoro. `report.zip_entries` resta
  un elenco descrittivo compatibile con i consumer esistenti.

## 7. PE, ELF e Mach-O: metadati sicuri e finding

- **PE**: parsing manuale con `struct` di DOS header, PE header, optional
  header PE32/PE32+, section table (96 sezioni), data directories (16),
  import table (300 import con offset thunk). Per ogni sezione calcola
  dimensione virtuale/raw, flag e entropia; entropia > 7 produce finding
  `high_entropy_section` (non verdetto antivirus). Gli import noti vengono
  mappati a regole (`command_exec`, `process_injection`, `dynamic_loading`,
  `network_api`, `debugger_or_vm_check`, ecc.) con provenienza osservata;
  le stringhe in chiaro alimentano URL/domini/IP e il finding
  `suspicious_literal`. Header o import malformati danno `partial` con
  `structure.malformed`; un PE silenzioso senza import né stringhe resta
  `partial`/`inconclusive` se il parsing non è completo.
- **ELF**: parsing manuale di header ELF32/ELF64, endianness little/big,
  program header (64 segmenti), section header (96 sezioni), flag
  segmenti/sezioni (`R`, `W`, `X`), interprete (`PT_INTERP`), dynamic
  section (`DT_NEEDED`), stringhe/IOC. Un segmento o sezione con flag
  scrivibili ed eseguibili produce `elf_wx_segment`; un riferimento a
  `ld.so.preload` in chiaro produce `ld_preload_reference` con offset e
  provenienza `elf_content`. Header o offset corretti ma incompleti danno
  `partial`/`inconclusive` con `next_step`; nessun disassembler né
  esecuzione.
- **Mach-O**: parser `struct` per magic 32/64/fat, endianness, load command
  (256), segmenti (64), librerie (200), rpath, flag W^X e code signature;
  header malformati/limitati danno `partial`/`inconclusive` con motivo;
  stringhe/IOC bounded. Nessuna esecuzione.
- Nessun binario viene caricato in memoria eseguibile o passato a un
  linker/emulatore.

## 8. Metodologia del rischio

Identificativo `kraken-static-evidence-v2`, versione `2.0`,
`experimental=true`, `labeled_corpus=false`, `not_antivirus_verdict=true`.
Formula esplicita (anche in `risk.formula` e
`risk.methodology.formula` / `coverage.risk_methodology.formula`):

`score = min(100, sum(peso massimo per ogni regola distinta) + min(15, max(0, categorie_distinte - 1) * 5) + min(10, max(ioc_count, network_count) * 2))`

1. Per ogni regola distinta osservata nei finding si prende la severità
   massima: `critical=40`, `high=25`, `medium=10`, `low=4`. Ogni regola è
   conteggiata una volta (tutte, non solo le prime 20); `contributors` elenca
   la ripartizione per regola.
2. Il bonus multi-segnale aggiunge `min(15, max(0, categorie_distinte - 1) * 5)`
   quando finding di categorie diverse compaiono insieme; il contributore
   `category_spread_bonus` lo mostra.
3. I letterali di rete/IOC aggiungono `min(10, max(ioc_count, network_count) * 2)`
   (tetto 10), contributore `network_or_ioc_literals`.
4. Il punteggio è la somma limitata a 100; `raw_score` mostra il valore prima
   del cap e `capped` indica se il cap è stato applicato. Se non ci sono
   finding né letterali, oppure lo stato è `unsupported`/`error`,
   `status="not_assessed"` e `score=null` con motivo; non viene mai
   restituito 0 come "sicuro".
5. `band` mappa lo score in fasce sperimentali (`low` 1–24, `moderate` 25–49,
   `high` 50–74, `critical` 75–100) ed è ripetuto top-level come `risk_band`;
   `explanation` è una lista di righe leggibili (riepilogo, contributi,
   letterali, limiti) e ogni finding ha `explanation` dalla mappa
   regola/categoria. `verdict_reason` riporta i primi 3 finding (`rule`,
   severità, riga, descrizione) e viene ereditato da `summary.statement`
   mostrato in UI. Il valore `risk.score` è sperimentale/lab-only: manca un
   corpus etichettato e non vengono dichiarati precision/recall di produzione;
   i numeri del benchmark sintetico autolabeled sono solo diagnostici.

Esempio: un PE sospetto con più finding high e un URL ottiene uno score
sperimentale limitato a 100, `verdict="indicators_observed"`, confidenza
`medium` se `complete` (altrimenti `low`); la UI deve mostrare metodologia e
`experimental=true`.

## 9. Fixture e manifest

- Generatore deterministico: `services/kraken/tests/unit/static_fixtures.py`
  (64 fixture sintetiche, nessun malware reale, nessun campione esterno,
  nessuna dipendenza di rete). I ZIP usano `ZIP_STORED` con header,
  `create_system=3` e data fissi; i GZIP usano header fisso (OS=3) e blocchi
  deflate stored; le bomb usano un flusso deflate raw costante incorporato.
  Gli hash sono stati verificati identici su Windows Python 3.15.2 e Linux
  Python 3.11.18 (`python:3.11-slim-bookworm`).
- Manifest: `services/kraken/tests/fixtures/file_analysis/manifest.json`
  (`schema="kraken.static_fixtures.v1"`, `generated_by`, `provenance` e per
  ogni voce `name`, `category`, `extension`, `size`, `sha256`,
  `provenance`). Il test `test_fixture_manifest_records_hashes_size_and_provenance`
  verifica che ogni hash, dimensione, categoria e provenienza corrisponda ai
  byte rigenerati.
- Categorie coperte: sorgenti benigni/positivi/malformati, strutturati
  JSON/YAML/XML/CSS/SQL/batch/config, PE/ELF/Mach-O benigni/positivi/
  malformati, OOXML con macro, archivi benigni/positivi/bomb/nested/limit/
  borderline/malformati, PDF, OLE/7z/RAR e file vuoto.
- Esempi di voci del manifest:

| Fixture | Categoria | Est. | Byte | SHA-256 |
|---|---|---|---:|---|
| `benign_cpp_calculator` | `source_benign` | `.cpp` | 393 | `5d339c6054fce62f4f67e091419a382e17cfa4d202c83b8ea0ce2d6ac4b9a86f` |
| `benign_pe` | `binary_benign` | `.exe` | 1024 | `57b113565ba0640e41a5c64ec83e5cb99cc717fe55b61e657b6a56a2b6d6e279` |
| `suspicious_pe` | `binary_positive` | `.exe` | 1024 | `30fb10a6e4e696e2f199cc7021fcc4de5a5122b67733349f7202818a0bc245ae` |
| `benign_elf` | `binary_benign` | `.elf` | 696 | `62b65577bb652e0d5c1ef73d0583a676567abde99d1e695e37ae73172c04f6a8` |
| `suspicious_elf` | `binary_positive` | `.elf` | 736 | `64a48b3fed2a6aec5a1d211e1c411ec20e70d926099c85665cdd0940f96ba212` |
| `malformed_pe` | `binary_malformed` | `.exe` | 87 | `82d912cfbab60781a182b723badf35ec3c02e2a90a06a33e2216b439fb99fa20` |
| `malformed_elf` | `binary_malformed` | `.elf` | 16 | `69aa6b82d3b9e2bc578213ac6f77a0c1959053798cb026b96bac125d878b6766` |
| `benign_zip` | `archive_benign` | `.zip` | 132 | `701e2c41932dce9aa1bd136d84030ad86975be6c78721e5a929815bbd127fb6e` |
| `malicious_zip_traversal_symlink` | `archive_positive` | `.zip` | 358 | `ebf5425fa5c2b0ed839f98621af47b29b13e7a0478f487bd991fdb89e36fe011` |
| `nested_zip` | `archive_nested` | `.zip` | 374 | `3d9fc80dc0514e9d6b04992963465f52697050264da2195e4e4a3cccb2f72611` |
| `nested_zip_depth_limit` | `archive_limit` | `.zip` | 473 | `2bec01f589d292da19acea6a45767eac8a285fd8efd4b8a562175d93c16e2711` |
| `zip_bomb_ratio` | `archive_bomb` | `.zip` | 1147 | `80f9c0be36d449b77fc161d1c61f3436715a86d41583aab69d3fe90f46380fb5` |
| `gzip_bomb_ratio` | `archive_bomb` | `.gz` | 1051 | `aee609df863ee6dbfd7e535f7a94ef7a2f3c1d4278ad808e38e094ea3ccfda79` |
| `encrypted_zip` | `archive_borderline` | `.zip` | 140 | `edd0812d8f90488c0e3ad54c4543d8344ff6f538aa715113f66169949f122063` |
| `empty_file` | `unsupported` | `.bin` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

Poiché il corpus è sintetico e non etichettato, gli score restano
sperimentali/lab-only e i test non dichiarano precision/recall.

## 10. Report: campi, esempio JSON e handoff Frontend

Il report di `analyze_sample` è un oggetto JSON diviso in top-level e blocco
annidato `static_triage` (contratto dati additivo `kraken.analysis_report.v1`,
2026-12-27; nessuno schema condiviso modificato). Gli esempi JSON sotto sono
uno snapshot 2026-12-29 (versione aggiornata a `k5.0-bounded`); i campi restano
compatibili, ma oggi `benign_json` e' `source_json`/`complete` con parser
`specific` e ogni finding include `description`, mentre `summary.statement`
riporta `verdict_reason` con i top finding. I campi top-level sono:

- identità e stato: `filename` (caratteri di controllo sostituiti con `?`,
  massimo 255 caratteri; il contenuto HTML/script resta dato JSON letterale),
  `sha256` (hash dell'intero file in streaming), `size`, `file_type`,
  `language`, `parser` (`kind: specific|generic`, `language`, `name`,
  `version`, `note`), `engine` (`{name:"kraken-static",
  version:"k5.0-bounded"}`), `analysis_status`, `verdict`, `verdict_reason`,
  `confidence`, `confidence_reason`, `risk`, `risk_score`, `risk_status`,
  `status_reason`, `next_step`, `limitations`, `provenance`, `error`,
  `analyzed_at`;
- copertura ed evidenze: `coverage` (`formats`, `parser`, `checks` con
  `name`/`status` `ran|skipped|limit`/`detail`, `limits`), `limits` (oggetto,
  uguale a `coverage.limits` e `static_triage.limits`), `indicators`
  (`findings_count`, `rules`, `network_literals_count`, `iocs_counts`),
  `iocs`, `zip_entries`, `process_tree`, `dns_history`, `candidate_sigma`,
  `aegis_summary`;
- condizionali: `archive` (solo per contenitori archivio), `detonation`,
  `requested_engines`.

Il blocco `static_triage` contiene i campi tecnici dettagliati: `status`,
`verdict`, `verdict_reason`, `confidence`, `confidence_reason`, `risk`,
`risk_score`, `risk_status`, `status_reason`, `next_step`, `parser`,
`coverage`, `limits`, `indicators`, `findings` (regola, categoria, severità,
riga/colonna/offset quando applicabili, `end_offset`, evidenza, fonte,
`provenance.kind="observed"`), `network_literals`,
`network_literal_references`, `structure`, `summary` (`checks_run`,
`checks_limited`, `checks_skipped`, `findings_count`,
`network_literals_count`, `statement`, `not_an_antivirus_verdict`),
`provenance`, `unknowns`, `error`, più `sha256`, `size`, `engine`, `tool`;
`archive`/`iocs` sono additivi per formato. `findings` non è top-level: un
consumer UI deve leggere `static_triage.findings` (e
`static_triage.archive`/`static_triage.structure`).

Esempio di calcolatrice C++ benigna (`benign_cpp_calculator`, estratto fedele
dell'output reale; SHA-256 della fixture):

```json
{
  "filename": "calculator.cpp",
  "sha256": "5d339c6054fce62f4f67e091419a382e17cfa4d202c83b8ea0ce2d6ac4b9a86f",
  "size": 393,
  "file_type": "source_cpp",
  "language": "cpp",
  "parser": {"kind": "specific", "language": "cpp", "name": "kraken-c-lexical", "version": "k4.2-bounded", "note": "bounded C/C++ lexical scan; no preprocessor, compilation or execution"},
  "engine": {"name": "kraken-static", "version": "k4.2-bounded"},
  "analysis_status": "complete",
  "verdict": "no_indicators_in_declared_checks",
  "verdict_reason": "declared static checks found no suspicious API, literal or network indicator; this is not a benign verdict",
  "confidence": "medium",
  "confidence_reason": "bounded source checks completed; no dynamic behaviour observed",
  "risk": {
    "status": "not_assessed", "score": null, "experimental": true,
    "labeled_corpus": false, "not_antivirus_verdict": true, "contributors": [],
    "reason": "no risk score computed: zero indicators observed in declared checks (format_detection, c_structure_scan, risky_api_scan, string_literal_scan); absence of indicators is not evidence of safety"
  },
  "risk_score": null,
  "risk_status": "not_assessed",
  "status_reason": "",
  "next_step": "no indicators in the declared static checks only; do not treat as benign; dynamic confirmation requires Aegis deep static or an isolated detonator",
  "coverage": {
    "formats": ["source_cpp"],
    "checks": [
      {"name": "format_detection", "status": "ran"},
      {"name": "c_structure_scan", "status": "ran"},
      {"name": "risky_api_scan", "status": "ran"},
      {"name": "string_literal_scan", "status": "ran"},
      {"name": "preprocessor_expansion", "status": "skipped"},
      {"name": "compilation", "status": "skipped"},
      {"name": "execution", "status": "skipped"}
    ],
    "limits": {"max_source_bytes": 2097152, "max_source_lines": 20000, "max_source_seconds": 2.0, "max_findings": 100, "max_string_literals": 500, "max_string_literals_scanned": 2000, "max_structure_items": 50, "max_network_references": 150}
  },
  "limits": {"max_source_bytes": 2097152, "max_source_lines": 20000, "max_source_seconds": 2.0, "max_findings": 100, "max_string_literals": 500, "max_string_literals_scanned": 2000, "max_structure_items": 50, "max_network_references": 150},
  "indicators": {"findings_count": 0, "rules": [], "network_literals_count": 0, "iocs_counts": {}},
  "static_triage": {
    "status": "complete", "verdict": "no_indicators_in_declared_checks",
    "findings": [], "network_literals": {"urls": [], "domains": [], "ips": []},
    "summary": {"checks_run": ["format_detection", "c_structure_scan", "risky_api_scan", "string_literal_scan"], "checks_limited": [], "checks_skipped": ["preprocessor_expansion", "compilation", "execution"], "findings_count": 0, "network_literals_count": 0, "not_an_antivirus_verdict": true},
    "error": null
  }
}
```

Esempio di sorgente con indicatori (`suspicious_python`, estratto fedele):

```json
{
  "filename": "suspicious_python.py",
  "file_type": "source_python", "language": "python",
  "parser": {"kind": "specific", "language": "python", "name": "kraken-python-lexical", "version": "k4.2-bounded"},
  "analysis_status": "complete", "verdict": "indicators_observed",
  "verdict_reason": "6 indicator(s) found in declared python checks",
  "confidence": "medium", "confidence_reason": "observed indicators are static facts; behaviour is not executed",
  "risk": {"status": "scored", "score": 64, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true, "reason": "experimental score 64 from 4 finding(s) and 2 network/IOC literal(s); weighted sum capped at 100; no labeled corpus calibration; not an antivirus verdict", "contributors": [{"rule": "command_exec", "count": 2, "weight": 25}, {"rule": "dynamic_code_exec", "count": 1, "weight": 25}, {"rule": "network_api", "count": 1, "weight": 10}, {"rule": "network_or_ioc_literals", "count": 2, "weight": 4}]},
  "risk_score": 64, "risk_status": "scored", "status_reason": "",
  "next_step": "review findings with line references; use Aegis deep static or an isolated detonator to confirm behaviour",
  "limits": {"max_source_bytes": 2097152, "max_source_lines": 20000, "max_source_seconds": 2.0, "max_findings": 100, "max_string_literals": 500, "max_string_literals_scanned": 2000, "max_structure_items": 50, "max_network_references": 150},
  "indicators": {"findings_count": 4, "rules": ["command_exec", "dynamic_code_exec", "network_api"], "network_literals_count": 2, "iocs_counts": {}},
  "static_triage": {
    "status": "complete", "verdict": "indicators_observed",
    "findings": [
      {"rule": "command_exec", "category": "execution", "severity": "high", "line": 6, "column": 5, "offset": 60, "end_offset": 70, "evidence": "os.system(\"id\")", "source": "code", "provenance": {"kind": "observed"}},
      {"rule": "command_exec", "category": "execution", "severity": "high", "line": 7, "column": 5, "offset": 80, "end_offset": 97, "evidence": "subprocess.Popen([\"sh\", \"-c\", \"whoami\"])", "source": "code", "provenance": {"kind": "observed"}}
    ],
    "network_literals": {"urls": ["https://c2.example.net/gate"], "domains": ["c2.example.net"], "ips": []},
    "error": null
  }
}
```

Esempio PE sospetto (`suspicious_pe`, estratto fedele; `benign_pe` è
`complete`/`no_indicators_in_declared_checks`/`not_assessed`/`score=null`):

```json
{
  "filename": "suspicious_pe.exe", "file_type": "pe", "language": "pe",
  "parser": {"kind": "specific", "language": "pe", "name": "kraken-pe-parser", "version": "k4.2-bounded"},
  "analysis_status": "complete", "verdict": "indicators_observed", "confidence": "medium",
  "risk": {"status": "scored", "score": 100, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true},
  "risk_score": 100, "risk_status": "scored",
  "next_step": "review PE findings/imports/sections; use Aegis deep static or an isolated detonator to confirm behaviour",
  "limits": {"max_binary_seconds": 2.0, "max_pe_sections": 96, "max_imports": 300, "max_strings": 20000, "ioc_scan_bytes": 8388608},
  "indicators": {"findings_count": 8, "rules": ["command_exec", "debugger_or_vm_check", "dynamic_loading", "network_api", "process_injection", "suspicious_literal"], "network_literals_count": 2, "iocs_counts": {"ips": 0, "domains": 1, "urls": 1, "sha256": 0, "emails": 0}},
  "static_triage": {
    "status": "complete", "verdict": "indicators_observed",
    "structure": {"pe_format": "PE32", "metadata": {"machine": "x86"}, "imports": [{"dll": "KERNEL32.dll", "name": "VirtualAllocEx", "thunk_offset": 566}]},
    "findings": [
      {"rule": "process_injection", "category": "defense_evasion", "severity": "high", "offset": 566, "end_offset": 570, "evidence": "KERNEL32.dll!VirtualAllocEx", "source": "pe_import", "provenance": {"kind": "observed"}},
      {"rule": "process_injection", "category": "defense_evasion", "severity": "high", "offset": 570, "end_offset": 574, "evidence": "KERNEL32.dll!WriteProcessMemory", "source": "pe_import", "provenance": {"kind": "observed"}}
    ],
    "network_literals": {"urls": ["http://c2.example.net/dropper.bin"], "domains": ["c2.example.net"], "ips": []},
    "error": null
  }
}
```

Esempi ELF (estratti fedeli):

```json
{
  "benign_elf": {"file_type": "elf", "parser": {"kind": "specific", "name": "kraken-elf-parser", "version": "k4.2-bounded"}, "analysis_status": "complete", "verdict": "no_indicators_in_declared_checks", "risk": {"status": "not_assessed", "score": null, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true}, "risk_score": null, "risk_status": "not_assessed", "indicators": {"findings_count": 0, "rules": [], "network_literals_count": 0, "iocs_counts": {"ips": 0, "domains": 0, "urls": 0, "sha256": 0, "emails": 0}}},
  "suspicious_elf": {"file_type": "elf", "analysis_status": "complete", "verdict": "indicators_observed", "confidence": "medium", "risk": {"status": "scored", "score": 41, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true}, "risk_score": 41, "risk_status": "scored", "indicators": {"findings_count": 2, "rules": ["elf_wx_segment", "ld_preload_reference"], "network_literals_count": 3, "iocs_counts": {"ips": 0, "domains": 2, "urls": 1, "sha256": 0, "emails": 0}}, "static_triage": {"findings": [{"rule": "elf_wx_segment", "severity": "medium", "evidence": "segment=0 type=0x1 flags=RWX", "source": "elf_segment", "provenance": {"kind": "observed"}}, {"rule": "ld_preload_reference", "severity": "high", "offset": 294, "end_offset": 312, "source": "elf_content", "provenance": {"kind": "observed"}}], "network_literals": {"urls": ["http://elf.example.net/payload"]}}}
}
```

Esempi di archivi bounded (estratti fedeli):

```json
{
  "benign_zip": {"file_type": "zip", "analysis_status": "complete", "verdict": "no_indicators_in_declared_checks", "risk_status": "not_assessed", "risk_score": null, "archive": {"format": "zip", "status": "complete", "entries_seen": 1, "extracted_to_disk": false, "bomb_suspected": false, "nested_archives": 0, "reasons": []}, "static_triage": {"findings": [], "network_literals": {"urls": [], "domains": [], "ips": []}}},
  "malicious_zip_traversal_symlink": {"file_type": "zip", "analysis_status": "complete", "verdict": "indicators_observed", "risk": {"status": "scored", "score": 39, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true}, "risk_score": 39, "risk_status": "scored", "archive": {"format": "zip", "status": "complete", "entries_seen": 3, "extracted_to_disk": false, "bomb_suspected": false, "nested_archives": 0, "reasons": []}, "static_triage": {"findings": [{"rule": "archive_path_traversal", "severity": "high", "evidence": "../escape.txt"}, {"rule": "archive_symlink", "severity": "medium", "evidence": "link"}], "network_literals": {"urls": ["http://203.0.113.50/x"], "domains": [], "ips": ["203.0.113.50"]}, "summary": {"findings_count": 2, "network_literals_count": 2}}},
  "zip_bomb_ratio": {"file_type": "zip", "analysis_status": "partial", "verdict": "indicators_observed", "risk_status": "scored", "risk_score": 25, "archive": {"format": "zip", "status": "partial", "entries_seen": 1, "bomb_suspected": true, "extracted_to_disk": false, "reasons": ["ZIP member bomb.bin compression ratio 1015.078 exceeds 100.0"]}, "static_triage": {"findings": [{"rule": "archive_compression_ratio", "severity": "high", "evidence": "member=bomb.bin size=1048576 compressed=1033 ratio=1015.078"}]}},
  "nested_zip_depth_limit": {"file_type": "zip", "analysis_status": "partial", "verdict": "inconclusive", "confidence": "low", "risk": {"status": "not_assessed", "score": null, "experimental": true, "labeled_corpus": false, "not_antivirus_verdict": true}, "risk_score": null, "risk_status": "not_assessed", "status_reason": "nested archive depth/limit reached at level1.zip!level2.zip!level3.zip", "next_step": "review archive limits/encrypted/malformed reasons manually; do not treat as benign; use an isolated environment for controlled unpacking if authorized", "archive": {"format": "zip", "status": "partial", "entries_seen": 3, "extracted_to_disk": false, "bomb_suspected": false, "nested_archives": 2, "reasons": ["nested archive depth/limit reached at level1.zip!level2.zip!level3.zip"]}, "static_triage": {"findings": [], "network_literals": {"urls": [], "domains": [], "ips": []}}}
}
```

Esempi di stato unsupported, parser generico parziale, malformato/timeout ed
errore (estratti fedeli; timeout ottenuto impostando `ARCHIVE_MAX_SECONDS=0`
nel test, errore ottenuto iniettando un'eccezione nel percorso reale di
`analyze_sample`):

```json
{
  "empty_file": {"analysis_status": "unsupported", "verdict": "inconclusive", "verdict_reason": "empty file: no content to analyse", "risk": {"status": "not_assessed", "score": null, "reason": "no risk score computed: analysis status is unsupported; no evidence-based indicator score can be produced"}, "risk_status": "not_assessed", "risk_score": null, "next_step": "upload a non-empty file", "static_triage": {"parser": {"kind": "generic", "name": "kraken-empty", "version": "k4.2-bounded"}, "findings": [], "error": null}},
  "benign_json": {"file_type": "source_json", "analysis_status": "partial", "verdict": "inconclusive", "confidence": "low", "risk_status": "not_assessed", "risk_score": null, "status_reason": "generic parser for json: only bounded IOC extraction ran; language-specific checks did not run", "static_triage": {"parser": {"kind": "generic", "name": "kraken-generic-text-ioc", "version": "k4.2-bounded"}, "findings": [], "error": null}, "coverage": {"checks": [{"name": "format_detection", "status": "ran"}, {"name": "language_detection", "status": "ran"}, {"name": "strings_ioc_extract", "status": "ran"}, {"name": "language_specific_scan", "status": "skipped"}, {"name": "execution", "status": "skipped"}]}},
  "malformed_zip": {"file_type": "zip", "analysis_status": "partial", "verdict": "inconclusive", "risk_status": "not_assessed", "risk_score": null, "status_reason": "malformed ZIP archive: BadZipFile: File is not a zip file", "archive": {"status": "partial", "entries_seen": 0, "extracted_to_disk": false, "reasons": ["malformed ZIP archive: BadZipFile: File is not a zip file"]}, "static_triage": {"findings": [], "error": null}},
  "timeout_zip": {"file_type": "zip", "analysis_status": "partial", "verdict": "inconclusive", "confidence": "low", "risk_status": "not_assessed", "risk_score": null, "status_reason": "archive scan exceeded 2.0 s time budget", "archive": {"status": "partial", "entries_seen": 0, "extracted_to_disk": false, "reasons": ["archive scan exceeded 2.0 s time budget"]}, "coverage": {"checks": [{"name": "container_structure_scan", "status": "limit"}, {"name": "time_budget", "status": "limit"}]}, "static_triage": {"findings": [], "error": null}},
  "error_zip": {"file_type": "binary", "analysis_status": "error", "verdict": "inconclusive", "confidence": "low", "risk_status": "not_assessed", "risk_score": null, "status_reason": "RuntimeError: synthetic failure for error report example", "next_step": "static engine error: do not treat as benign; retry or inspect the source manually", "static_triage": {"parser": {"kind": "generic", "name": "kraken-static-error", "version": "k4.2-bounded"}, "findings": [], "error": "static triage error: RuntimeError: synthetic failure for error report example"}}
}
```

**Handoff Frontend — contratto `kraken.analysis_report.v1` (additivo, 2026-12-27; nessuna modifica UI in questa corsia):**

- Contratto backend versionato: top-level `analysis_status`, `verdict`,
  `verdict_reason`, `confidence`, `confidence_reason`, `risk.status`/`score`,
  `limits` (oggetto), `indicators` (riepilogo), `coverage.checks`, `archive`
  (solo archivi), `detonation` (quando presente), `aegis_summary`; dettagli in
  `static_triage.findings` / `structure` / `network_literals` / `summary`.
  Non leggere `findings` al top-level: non esiste in `analyze_sample`.
- Mostrare sempre `analysis_status`, `verdict`, `verdict_reason`, `confidence`,
  `risk.status`/`experimental`, elenco `coverage.checks` con stato
  `ran|skipped|limit`, `limits`, `indicators`, `parser.kind`, `next_step` e
  `limitations`.
- Se `risk.status="not_assessed"` e `score=null`, mostrare "non valutato /
  inconclusivo" con il motivo; non mostrare 0, "safe", "clean" o "nessun
  rischio". Se `verdict="no_indicators_in_declared_checks"`, mostrare
  "nessun indicatore nei controlli dichiarati", non "benigno".
- Non dedurre mai un verdetto da campo assente, `unknown`, stato `unsupported`
  o assenza di indicatori: il fallback UI è "non disponibile/non valutato",
  non una verdict benigna. Un parser `generic` resta `partial` con
  `language_specific_scan` `skipped`.
- Rendere `filename`, evidenze, `provenance.raw_name`, `member`, `archive`,
  `next_step` e messaggi di errore come testo (es. `textContent`/escape DOM),
  mai come HTML: il backend sostituisce i caratteri di controllo ma conserva
  `<`, `>`, `&`, virgolette e Unicode come dati JSON letterali. `candidate_sigma`
  è una regola YAML candidata non eseguibile, non un verdetto.
- Per `detonation`, mostrare stato, `adapter_status`, `reason`, `run_id`,
  `lifecycle`, `artifacts`, e non presentare `unavailable`/`error`/`partial`
  come detonazione riuscita. Per `aegis_summary.sandbox_awareness`, mostrare
  "non valutato/inconclusivo", mai "safe"; `aegis_summary.schema` è
  `kraken.analysis_summary.v1` (proposta additiva, non interop live).
- Gli esempi JSON e questo elenco sono l'accettazione dati/API per il branch
  Frontend; nessun template/JS/React è stato modificato qui.

## 11. CAPEv2 opzionale: adapter, stati e gate dinamico

L'adapter opzionale è `run_cape_v2_adapter` in
`services/kraken/app/services/file_analysis.py`; il processo web legge solo
byte (max `FILE_ANALYSIS_MAX_BYTES`), verifica SHA-256 e invia HTTP a CAPEv2.
Non esegue mai il campione. Configurazione tramite variabili già esistenti:

```dotenv
DETONATION_ENABLED=true
DETONATION_PROVIDER=cape
CAPE_URL=http://cape.internal:8000
CAPE_API_TOKEN=...          # header Authorization: Token ... se presente
CAPE_MACHINE=win11          # opzionale
CAPE_POLL_INTERVAL_S=5
DETONATION_TIMEOUT_S=120    # include invio, analisi e download report
```

Endpoint CAPEv2 usati: `POST /apiv2/tasks/create/file/`,
`GET /apiv2/tasks/status/<id>/`,
`GET /apiv2/tasks/get/report/<id>/json/`. Il provider `http` generico e il
comportamento legacy di `detonation.py` restano invariati.

Stati dell'adapter:

| Stato | Quando | Effetto sul report |
|---|---|---|
| `unavailable` | `DETONATION_ENABLED=false`, provider diverso da `cape`, `CAPE_URL` vuoto | `detonation` con `unavailable` + motivo, report statico completo; `limitations` static-only |
| `error` | SHA non valido, campione illeggibile/oltre limite/hash mismatch, errore HTTP/JSON/protocollo/trasporto, stato CAPE fallito (`failed_analysis`, `failed_processing`, `failed_reporting`, `banned`, `failed`), SHA del target non coerente, report non normalizzabile | `detonation` con `error`/`adapter_status=error` e motivo; nessun dato dinamico inventato |
| `partial` | annullamento prima o dopo la sottomissione, timeout dopo sottomissione, report senza SHA target (binding non verificato) | `partial=true`, `run_id` e artefatti presenti se disponibili, motivo; il report statico resta utilizzabile |
| `completed` | task in stato `reported`, report JSON ricevuto, normalizzato e SHA del campione verificato | merge di `process_tree`, `dns_history`, `iocs`, `mitre`, `behavior`, provenance `detonation:cape:<run_id>` |

Dettagli:

- **run ID**: task ID CAPEv2 validato numerico; esposto in
  `detonation.run_id`; usato nella provenance e negli artefatti.
- **lifecycle**: lista bounded (max 30 eventi) con `stage` (`configure`,
  `validate`, `read_sample`, `submit`, `status`, `cancel`, `timeout`,
  `report`, `normalize`, `complete`, `transport`), `status`, `at` ISO e
  dettagli non segreti (`http_status`, `state`, `poll`, `run_id`, `bytes`).
- **timeout/cancellazione**: `timeout_s` minimo 1.0 s; il timeout vale
  dall'inizio della configurazione fino al report; `cancel_event` può
  interrompere prima della sottomissione, durante il polling o prima del
  report; lo stato risultante è `partial` con `timeout`/`cancel_requested`
  espliciti, senza dichiarare completamento.
- **artefatti e provenance**: `artifacts` contiene
  `cape_task_submission` (`run_id`, `sample_sha256`, `source`, `provenance`,
  `executed_in_web_process=false`) e `cape_report_json` (`run_id`,
  `sample_sha256`, `sha256` del report, `size`, `source`, `provenance`,
  `bounded=true`). `report_summary` espone conteggi normalizzati e hash del
  report; non allega il report grezzo al report Kraken.
- **modalità degradate**: se CAPE non è configurato il job statico resta
  `completed` con `analysis_status="complete"`; `detonation` è `unavailable`
  o `disabled`/`not_requested` secondo il percorso; Aegis non blocca mai il
  triage statico.

Prove eseguite: `tests/unit/test_cape_adapter.py` (23 test) usa un server
HTTP fake locale e verifica submit/poll/report, normalizzazione, SHA binding,
timeout (`~1 s`), cancellazione, JSON malformato, errori HTTP, task fallito,
provider non configurato, merge con report statico, outbox e parser Aegis.
`tests/unit/test_detonation_cape.py` (4 test) copre il percorso legacy
`detonation.py`. Sono test adapter/protocollo: **nessun campione è stato
detonato e nessun KVM/VM è stato usato**.

Gate CAPE reale: **BLOCKED**. Non è disponibile in questa verifica un host
KVM/VM disposable separato con snapshot pulito e rete egress-deny. La prova
live storica del 2026-12-20 è descritta in `docs/KRAKEN_DETONATION.md` e
nell'evidenza raw del repository; non è stata rieseguita in questo passaggio
e non viene usata come prova corrente. Il provisioning completo K3b e
l'isolamento dell'host CAPEv2 restano gate separati, non chiusi da questo
adapter.

## 12. Fattibilità Aegis nel guest CAPE: analisi statica e blocker

Obiettivo: verificare se un agent Aegis può essere installato/configurato
temporaneamente nel guest disposable per raccogliere processi, DNS e
connessioni, correlati a hash/run ID, senza comandi remoti e con rete
egress-deny-by-default. In questa verifica non esiste un guest disponibile:
è stata fatta solo analisi del codice `aegis-agent` (nessuna modifica a
`aegis-agent/**`, Brain, sensori o outbox).

Inventario read-only del 2026-12-27: Docker è attivo con stack condivisi/live
(incluso Kraken su `127.0.0.1:13000`/`18001`, immagini build locali e
`python:3.11-slim-bookworm` usata solo per il controllo hash read-only con
`--network none` e `--rm`); non esistono immagini/container guest CAPE/KVM con
snapshot pulito. WSL2 mostra `Ubuntu` Running (distribuzione condivisa, non
presunta disposable), `docker-desktop` Running e `kali-linux` Stopped;
`qemu-system-*`, `virsh`, `VBoxManage` e `vmrun` non sono nel PATH;
`HypervisorPresent=True`, ma il cmdlet Hyper-V/VM e il servizio `vmms` non sono
disponibili. Nessun guest dedicato autorizzato con rollback ed egress-deny è
utilizzabile: nessuna WSL/VM è stata avviata, modificata o usata per detonare
campioni.

| Area | Evidenza nel codice | Esito |
|---|---|---|
| Toolchain/build | `aegis-agent/go.mod:3` richiede `go 1.27.4`; `go version` locale: `go1.27.4 windows/amd64`; pacchetti Linux `.deb` e Windows `.msi` esistono | toolchain compatibile; build/runtime sul guest **BLOCKED** (nessun guest) |
| Profili/OS | `aegis-agent/internal/config/config.go:21-23` profili `sensor`, `endpoint`, `unified`, `router`; `SensorEnabled`/`EndpointEnabled` a `config.go:742-765`; flussi Linux/Windows in `internal/flow/source_linux.go:118` e `source_windows.go:16`; altre piattaforme `source_other.go:10` senza fonte | `sensor`/`unified` possono raccogliere telemetria su Linux/Windows; non verificato su guest reale |
| Packaging/installazione | `packaging/linux/DEBIAN/postinst:8-20` abilita `aegis-agent.service` ma non lo avvia; niente token nel pacchetto; `packaging/linux/etc/aegis-agent/aegis-agent.env.example:3-7` imposta `AEGIS_AGENT_PROFILE=unified`, `AEGIS_AGENT_MODE=full`, URL Brain e file token; MSI imposta `AEGIS_AGENT_PROFILE=unified`/`AEGIS_AGENT_MODE=full` e servizio `AegisAgent` in `packaging/windows/aegis-agent.wxs:23,39,46-48`; `docs/AEGISCTL_CLI.md:492-505` conferma enable-not-start e token operatore | installabile solo con token di enrollment monouso e configurazione operatore; nessuna prova su guest |
| Enrollment | `config.go:654-677` (`ValidateNetwork`) richiede heartbeat/update/commands/ack (o enroll-guard/report-guard/commands-guard/ack-guard per endpoint/unified); `ReadEnrollToken` in `config.go:715-739`; `EnsureIdentity` in `internal/agent/agent.go:83-230` usa `/enroll/enroll` e `/enroll/csr` | enrollment richiede Brain raggiungibile e token valido; non provato nel guest |
| Connettività/egress-deny | Tutti gli endpoint derivano dallo stesso base URL (`config.go:486-578`): `/telemetry/heartbeat`, `/telemetry/commands`, `/telemetry/report`, `/enroll/enroll`, `/enroll/csr`; `ValidateNetwork` valida URL HTTP(S) unici; `cmd/aegis-agent/main.go:248-250` usa `http.Transport{Proxy: http.ProxyFromEnvironment}` | con egress-deny serve allowlist verso Brain/gateway; **non esiste un canale telemetria separato dal canale comandi** nel client attuale |
| Comandi remoti | `internal/agent/agent.go:38` polla ogni 5 s; `Run` avvia il ticker comandi incondizionatamente (`agent.go:348,366`); `PollCommands` (`agent.go:547-620`) e `executeGuard` (`agent.go:1115-1185`) gestiscono `POLICY_APPLY`/`POLICY_ROLLBACK`, `CAPTURE_START`/`STOP`, `NETWORK_SCAN`, `DECOY_*`, `REPOINT_BRAIN` e azioni Guard; `internal/guard/actions/actions.go:66-108` esegue `KILL_PROCESS`, `KILL_PROCESS_TREE`, `BLOCK_IP`, `QUARANTINE_BINARY`, `REMOVE_PERSISTENCE`, `DNS_SINKHOLE`, `ISOLATE_HOST`, `DEISOLATE_HOST`, `YARA_SCAN`, `FIM_SET_WATCH` | la scelta del solo profilo `sensor` **non** garantisce assenza di comandi remoti: serve bloccare `/telemetry/commands` (e ack) a livello gateway/rete oppure una modifica dell'agent fuori ownership; nessun flag di configurazione disabilita il polling |
| Processi | `agent.go:381-388` avvia il monitor endpoint solo se `EndpointEnabled`; `agent.go:435-479` avvia eBPF Linux se `NODETRACE_EBPF`/collector disponibili e profilo kernel ok, altrimenti auditd o fallback; `internal/kernel/probe.go:123-160` richiede kernel Linux/BTF e privilegi `CAP_BPF`/`CAP_PERFMON`; Windows richiede collector/ETW e privilegi | copertura processi parziale/dipendente da kernel e privilegi; non verificata su guest |
| DNS e connessioni | `startFlowProducer`/`runFlowLoop` in `internal/agent/flow.go:17-104` alimenta una tabella flow bounded; `flow/source_linux.go:71-130` usa conntrack/AF_PACKET (`CAP_NET_RAW`) con fallback `/proc` (`flow/proc_source.go`); `flow/source_windows.go:16-100` usa `GetExtendedTcpTable` e UDP ETW; DNS: `flow/dns.go:92-115` e `flow_linux.go:13-47` leggono solo query DNS da `/var/log/dnsmasq.log` (o risposta parziale AF_PACKET in `source_linux.go:105`), non risposte DNS complete | connessioni e DNS sono raccolti in modo parziale, non completo; niente risposte DNS autorevoli né correlazione completa su Windows |
| Snapshot/rollback | CAPEv2 richiede snapshot pulito e ripristino prima di ogni campione (`docs/KRAKEN_DETONATION.md`); questa verifica non dispone di host KVM/guest/snapshot | installazione, raccolta, rollback e assenza di residui **BLOCKED**: nessuna prova runtime |
| Sandbox-awareness | Possibili sole evidenze osservabili: controlli ambientali dichiarati, ritardi/assenza di comportamento atteso, processi/connessioni attesi vs osservati; l'assenza di attività non è verdetto `safe` | nessuna telemetria guest raccolta; stato del blocco `sandbox_awareness` = `not_assessed`/`inconclusive`; nessuna promessa di rilevare ogni evasione |

**Raccomandazione/handoff per il guest (fuori ownership di questa corsia):**

1. Sul guest disposable, usare profilo `sensor` (o `unified` in mode
   `sensor`) e limitare la rete a: gateway/Brain solo per i path di
   enrollment e telemetria, con blocco esplicito di `/telemetry/commands` e
   `/telemetry/commands/ack` a livello di rete. Questa è una mitigazione
   esterna, non una garanzia dell'agent attuale.
2. In alternativa, l'owner `aegis-agent` deve aggiungere un'opzione
   supportata per disabilitare il polling comandi (e ack) e separare il
   canale telemetria; senza questa modifica il requisito "nessun comando
   remoto al guest" non è nativo.
3. Eseguire su guest con snapshot `clean`, rete host-only/egress-deny,
   nessuna condivisione host/guest, token monouso revocato dopo il test;
   raccogliere solo evidenze osservabili con timestamp/hash/run ID e
   ripristinare lo snapshot alla fine. Ripetere la prova reale solo quando
   l'host KVM/guest è disponibile.
4. Proposta puntuale per l'owner `aegis-agent`/Brain: (a) gateway/rete del
   guest con default-deny in uscita e allowlist solo verso il gateway per
   `/enroll/enroll`, `/enroll/csr`, `/telemetry/heartbeat`, `/telemetry/report`
   e `/telemetry/report/batch`, bloccando `GET /telemetry/commands` e
   `POST /telemetry/commands/ack`; (b) se serve una garanzia nativa, aggiungere
   un'opzione supportata per disabilitare il polling comandi (il profilo
   `sensor` da solo non lo disabilita) e separare il canale telemetria;
   (c) verificare con test sul guest che il polling non produca comandi e che
   gli ack non raggiungano il gateway, mantenendo hash/run ID, enrollment
   monouso, snapshot/rollback e cleanup documentati. Fonti e limiti di
   osservazione restano quelli della tabella: assenza di attività osservata
   non prova che il campione sia benigno né che l'evasione sia rilevata.

## 13. Riepilogo Kraken → Aegis: proposta additiva

`file_analysis.py` produce nel report locale il blocco top-level
`aegis_summary` con `schema="kraken.analysis_summary.v1"`:

- `sha256`, `run_id` (job ID), `filename`, `status`, `verdict`,
  `verdict_reason`, `confidence`, `confidence_reason`;
- `risk`: `status`, `score`, `scale`, `experimental=true`,
  `labeled_corpus=false`, `methodology_id`, `methodology_version`, `reason`,
  `contributors`;
- `coverage`: `formats`, `checks_run`, `checks_limited`,
  `checks_skipped`, `parser.kind/language/name/version`;
- `indicators`: `findings_count`, `rules` (max 20), `network_literals_count`,
  `iocs` (max 50 per tipo, stringhe max 512), `iocs_counts`;
- `provenance`: engine/versione, metodo, `report_provenance`,
  `analyzed_at`, e dopo detonazione `detonation.status/run_id/provenance/verdict/score`;
- `links`: `report` (`/api/v1/ops/analysis-jobs/<id>`), `correlation_id`;
- `limits`, `sandbox_awareness`, `sample_bytes_included=false`,
  `secrets_included=false`, `not_antivirus_verdict=true`.

`sandbox_awareness` è un blocco esplicito e conservativo:

```json
{
  "status": "not_assessed | inconclusive",
  "reason": "no guest Aegis telemetry is connected ...",
  "observable_evidence_fields": [
    "declared_environment_checks",
    "delay_or_absence_of_expected_behavior",
    "expected_processes",
    "observed_processes",
    "expected_connections",
    "observed_connections"
  ],
  "guest_telemetry": {"connected": false, "source": null},
  "no_activity_is_not_safe": true,
  "detection_guaranteed": false
}
```

Con detonazione `completed` ma senza telemetria guest lo stato diventa
`inconclusive` con motivo esplicito; con detonazione non completata resta
`not_assessed`. Il valore futuro `possible_evasion` è riservato a una
telemetria guest validata e non viene inventato. Non esiste alcun valore
`safe`.

**Contratto condiviso invariato:**

- `services/kraken/app/services/aegis_ingest.py` non è modificato; l'outbox
  esistente invia solo eventi `detonation.completed` con il payload attuale.
- `aegis_summary` è un campo additivo del report locale; non viene allegato
  automaticamente all'outbox per i job solo statici e non contiene byte del
  campione né segreti.
- Proposta per Brain/Terra: aggiungere in modo additivo
  `raw.analysis_summary` all'evento outbox `detonation.completed` (o un
  nuovo tipo evento solo dopo approvazione), con il corpo
  `aegis_summary`. Il consumer verificato è
  `aegis-brain/app/ingest/parsers/kraken.py` (`raw` viene preservato dal
  parser e redatto nei campi sensibili; test di compatibilità via
  subprocess in `test_cape_adapter.py`). Compatibilità: consumer che ignora
  campi `raw` sconosciuti continua a funzionare; nessuna migrazione DB o
  schema condiviso modificato.
- Verifica del consumer esistente: `test_cape_adapter.py` dimostra che
  l'evento outbox attuale **non** contiene `analysis_summary` (contratto
  invariato) e che il parser `aegis-brain/app/ingest/parsers/kraken.py`
  accetta in modo additivo `raw.analysis_summary` in un test di compatibilità
  via subprocess. Cosa serve al proprietario outbox/Brain: approvare il campo
  additivo (o un nuovo tipo evento), aggiungerlo al payload dell'evento con
  redazione coerente, aggiornare contratto/test e rollout; nessuna
  dichiarazione di interop live finché questi passi non sono fatti.
- Rollout proposto: (1) approvazione owner contratto; (2) aggiornare il
  consumer Brain e i test di compatibilità; (3) abilitare l'invio additivo
  via configurazione; (4) osservare un job di prova con outbox disabilitato
  e poi abilitato. Rollback: rimuovere il campo additivo o disabilitare
  l'invio; il payload precedente resta valido, nessun dato da cancellare.

## 14. Evidenza di verifica (questo passaggio)

Ambiente: Windows (win32), Python 3.15.2 (`.venv315`), pytest 9.2.0, Git
2.52.0.windows.1, Go 1.27.4 windows/amd64; controllo hash fixture anche su
Linux Python 3.11.18 (`python:3.11-slim-bookworm`, `--network none`, `--rm`);
worktree isolato `.tmp/kraken-file-analysis-wt`, branch
`5.0/kraken-file-analysis`, base
`79ff4593d393d8bd286948bd081624b6aba55e50`. Stack live
`http://127.0.0.1:13000/` non toccato.

| Comando | Exit | Esito |
|---|---|---|
| `python -m pytest tests/unit/test_static_cpp.py tests/unit/test_static_formats.py tests/unit/test_cape_adapter.py tests/unit/test_file_analysis.py tests/unit/test_analysis_engines.py tests/unit/test_detonation_cape.py -q --no-cov` | 0 | 108 passed, 13 warning, 16.03 s |
| `python -m pytest tests/unit -q --no-cov` | 0 | **451 passed, 2 skipped, 26 warning in 424.73 s**; skip: `test_smb_engine.py` (`impacket` opzionale assente), `test_source_ip_linux.py` (solo Linux) |
| `python -m pytest tests/integration -q --no-cov` | 0 | 55 passed, 16 warning, 13.89 s |
| `python ../check_kraken_fixture_hashes.py services/kraken` (Windows 3.15.2 e Linux 3.11.18) | 0 | 56 fixture / 56 manifest, `mismatches=0` su entrambe le piattaforme |
| `python -m pytest tests/unit/test_kraken_security_hardening.py -q --no-cov` | 0 | 4 passed, 0.84 s |
| `python -m py_compile app/services/static_triage.py app/services/file_analysis.py tests/unit/static_fixtures.py tests/unit/test_static_formats.py` | 0 | OK |
| `python -m ruff check <file modificati>` | 0 | `All checks passed!` |
| `python scripts/secret_scan.py` | 0 | `secret_scan: scanned 186 files, findings 0` |
| `git diff --check` | 0 | nessun errore di whitespace |
| Probe avversariale temporaneo (406 input mutati/ostili) | 0 | 0 eccezioni non gestite, 0 errori motore inattesi, max 7.5 ms, JSON valido; non committato |

Classificazione warning della suite completa (26, nessuno introdotto dal
codice file-analysis; nessuna soppressione globale aggiunta): Pydantic
`class Settings(BaseSettings)` (`app/core/config.py:10`, preesistente); 12
`slowapi` `asyncio.iscoroutinefunction` (dipendenza, Python 3.15); 1
Starlette/httpx `TestClient` (dipendenza); 5 SQLAlchemy `SAWarning` in
`test_k3_residuals.py` e `attack_service.py:42` (fuori perimetro); 7 Alembic
`path_separator` (`alembic/config.py:604`, configurazione preesistente). Il
warning `pytest_asyncio` `asyncio_default_fixture_loop_scope` non impostato è
in `pytest.ini` preesistente e non è stato soppresso né modificato. La suite
completa locale, interrotta nel passaggio precedente al timeout di 420 s
durante i test lenti degli script di backup su Windows, raggiunge ora
l'esito verde in 424.73 s: non era un test bloccato.

CI della corsia (run `52149067724`, SHA `b158a84` prima del fix): `Kraken Build
& Test` falliva solo `test_fixture_manifest_records_hashes_size_and_provenance`
(hash `benign_zip` atteso `052badec...` vs manifest `b7987c4b...`), riprodotto
e corretto con fixture deterministiche; gli altri failure sono fuori
ownership e già presenti sulla base `79ff459` (run `52086106412`):
`Lint & Analyze` → `npm audit` Frontend (`axios` 1.0.0–1.21.1
GHSA-6746-99mh-37fc e GHSA-26pv-57r2-4g6r high; `es-toolkit`
>=1.26.0 <1.53.1 GHSA-mc5p-3gj7-h877 high); `Supply Chain` → step Trivy
HIGH/CRITICAL (dettaglio nel SARIF del runner, non nel log); `Kraken Build &
Test` sulla base fallisce anche `Dependency audit` (`pillow 13.0.0`
CVE-2026-137940). Handoff richiesto agli owner Frontend/CI/Supply Chain;
lockfile, workflow e requirements non sono modificati qui.

Limiti dell'evidenza 2026-12-29: nessun test live CAPE/KVM in quel passaggio,
nessun guest Aegis, nessuno snapshot/rollback, nessun browser/UI (UI non
modificata allora), nessuna prova Compose mutativa. I test adapter usano
server fake/protocollo e fixture sintetiche.

### Verifica 2026-12-30 (`k5.0-bounded`)

Ambiente: Windows 11, Python 3.15.2 (`.venv315`), pytest 9.2.0, Node v26.13.1,
WSL2 Ubuntu 24.04 con dpkg-deb/GPG per i pacchetti e WiX 5.0.2 + PowerShell per
l'MSI. Stack live `127.0.0.1:13000` non toccato.

| Comando | Exit | Esito |
|---|---|---|
| `pytest tests/unit/test_static_formats.py -q --no-cov` | 0 | **62 passed** |
| `pytest tests/unit/test_static_formats.py tests/unit/test_static_cpp.py tests/unit/test_file_analysis.py tests/unit/test_analysis_engines.py tests/unit/test_upload_limits.py tests/unit/test_cape_adapter.py tests/unit/test_detonation_cape.py tests/unit/test_ui_k5.py -q --no-cov` | 0 | **157 passed**, 13 warning, 30.62 s |
| `ruff check` sui file modificati e `app tests` (via CI) | 0 | `All checks passed!` |
| `node --check app/static/js/analysis.js` (via CI js-syntax) | 0 | sintassi JS ok |
| fixture manifest (64 fixture) | 0 | test manifest verde nella suite `test_static_formats.py` |
| `SIGNING_MODE=unsigned bash scripts/build-server-deb.sh` (WSL2) | 0 | `aegis_5.0.0_amd64.deb`, `kraken_5.0.0_amd64.deb` (587,986 B), `aegis-suite_5.0.0_all.deb`, bundle `.tar.gz`, sidecar `.sha256`/`.signing.json`; `dpkg-deb -I/-c` ok |
| `powershell ... scripts/build-server-msi.ps1 -Edition kraken -Version 5.0.0 -OutDir .tmp\msi-check-kraken` | 0 | `kraken-server-5.0.0-x64.msi` (1,012,139 B), SHA-256 `a326487d...faa3e`, sidecar `.sha256`/`.signing.json` unsigned |
| `pytest scripts/tests/test_server_packaging.py scripts/tests/test_packaging_ci_contracts.py -q --no-cov` | 0 | 17 + 9 = **26 passed** |
| CAPE live 2026-12-30 (`scripts/cape_live_probe.py`) | 0 | task #5 `reported`, adapter `completed`, verdict `suspicious`, score 46, 3 processi, 7 signature, report SHA-bound; `info.machine.status=failed` per hard timeout 320 s; evidenza in `docs/benchmarks/5.0/raw/cape-live-2026-12-30/` |
| CI completa `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` | 0 | compileall, js-syntax, secret-scan **196 file/0 finding**, ruff, unit **546 passed/2 skipped** (888.65 s), integration **55 passed**, compose-config, SBOM 85 componenti/86 dependency entries; `pip-audit` saltato con `SKIP_PIP_AUDIT=1` |
| Browser smoke `python scripts/k5_browser_smoke.py` (Edge headless/Playwright, Postgres+Redis isolati) | 0 | **10/10 check**, 0 console/page errors, 36.6 s, cleanup pulito (`leftovers=[]`), 5 screenshot; check nuovi `analysis_report` e `analysis_suspicious_explanation_and_formula` (Explanation, descrizione finding, Formula, raw_score=66, capped=false, 66/100, severity=high); evidenza `docs/benchmarks/5.0/raw/kraken-browser-smoke-2026-12-30.json` |
| Fix timestamp browser (`events.js`, `analysis.js`, `operations.js`, `reports.js`) | 0 | Chromium rifiutava `dateStyle`/`timeStyle` insieme a `timeZoneName` (`TypeError: Invalid option : option`); passato a campi espliciti + fuso orario; smoke browser e `test_ui_k5.py` 15 passed |

Limiti dell'evidenza 2026-12-30: nessun guest Aegis e nessun test su malware
reale; niente clean install/upgrade/uninstall/join dei pacchetti `.deb`/MSI;
nessun test di escape/stress/soak. Lo smoke browser copre lo stack Kraken
standalone isolato (login, dashboard, eventi/timeline, analisi benigna e
sospetta, operazioni, ruolo viewer) ma non la suite Aegis completa con SSO,
né screen reader o login RDP/Xorg; gli screenshot sono temporanei e non
committati (restano solo dimensioni e flag nel JSON di evidenza). La shared
stack e' passata da 20 a 21 container per un container esterno non nostro
(`kraken-proto-6cb0ffeb-pg`), mentre i residui della run sono vuoti. I
pacchetti sono unsigned e non firmati in modo pubblico. CAPE live ha colpito
l'hard timeout della VM (agente non responsivo) dopo aver prodotto il report;
resta un lab a VM singola, non una prova di detection rate. Il guest Windows
nativo QEMU/KVM resta BLOCKED; il guest Linux nativo e' coperto dai gate
2026-12-30 in `docs/KRAKEN_CLAIM_MATRIX.md`.

### Verifica 2026-12-31 (`k5.0-bounded`, worktree `5.0/par-kraken-analysis`)

Ambiente: Windows 11, Python 3.15.2 (`.venv315`), pytest 9.2.0, Node
v26.13.1, WSL2 Ubuntu 24.04 con CAPEv2 live, Edge headless via Playwright;
stack live `127.0.0.1:13000` non toccato. Commit locali della corsia:
`2c175b7` (triage statico v2, regole codice, folder tree, EICAR, 7z,
filtri PE/IOC, UI, test), `bee75d5` (normalizzazione CAPE, downgrade
`failed`+0 processi, retry, test), `01293a2` (harness benchmark, raw e doc);
questo blocco documentale nel commit successivo.

| Comando | Exit | Esito |
|---|---|---|
| `pytest tests/unit/test_static_formats.py -q --no-cov` | 0 | **69 passed** (inclusi 2 test PE corroborazione/IOC binari) |
| `pytest tests/unit/test_static_cpp.py -q --no-cov` | 0 | **21 passed** |
| `pytest` mirato: static_formats, static_cpp, file_analysis, analysis_engines, upload_limits, cape_adapter, detonation_cape, ui_k5 | 0 | **167 passed** (raccolti 167) |
| CI completa `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` | 0 | compileall, js-syntax, secret-scan **198 file/0 finding**, ruff `All checks passed!`, unit **556 passed, 2 skipped, 26 warnings** (1095,95 s), integration **55 passed** (31,00 s), compose-config, SBOM 85 componenti/86 dependency entries; `pip-audit` saltato con `SKIP_PIP_AUDIT=1`; raw `docs/benchmarks/5.0/raw/full-suite-kraken-2026-12-31.txt` |
| `python scripts/k5_file_benchmark.py --out-dir .../file-analysis-2026-12-31` | 0 | 28 campioni: 14/14 sospetti rilevati, 9/9 benigni puliti (incluso `whoami.exe` 98.304 B), EICAR rilevato (`eicar_test_string`, score 10), 0 falsi positivi/negativi sul corpus autolabeled; 16 score, 30 finding di codice in 7 campioni, 26 check distinti, 7 folder tree/10 membri deep-scanned; 219,145 ms totali (mediana 0,513 ms, max 177,776 ms); `hash_lookup_performed=false` |
| CAPE live 2026-12-31 (`--cape-live`, guest Windows 11 Evaluation `cuckoo1`) | 0 | 3/3 adapter `completed` (task #7–#9, 692,605 s): `suspicious_batch` statico 94/critical vs CAPE `malscore` 10.0/score 100 `malicious` (26 signature, 10 processi, machine `failed`, durata 387 s); `suspicious_pe` statico 100/critical vs CAPE `malscore` 0.0/score 0 (0 processi, machine `failed`; live `benign` declassato a `unknown` post-fix); `os_whoami` statico pulito vs CAPE `malscore` 2.7/score 27 `unknown` (7 signature, 1 processo, machine `stopping`); raw `docs/benchmarks/5.0/raw/file-analysis-2026-12-31/`, doc `docs/benchmarks/5.0/kraken-file-analysis.md` |
| Browser smoke `python scripts/k5_browser_smoke.py` (Edge headless/Playwright, Postgres+Redis isolati) | 0 | **10/10 check**, 0 console/page errors, 33,96 s, shared stack 20→20 invariata, cleanup `clean=true`/`leftovers=[]`; check `analysis_suspicious_explanation_and_formula` verde anche per `raw_score=71`, `capped=false`, `71/100`, `band high`, spiegazione multi-segnale; evidenza `docs/benchmarks/5.0/raw/kraken-browser-smoke-2026-12-31.json` |
| `python scripts/k5_renormalize_cape_evidence.py --dir .../file-analysis-2026-12-31` | 0 | normalizzazione finale sui report grezzi: solo `suspicious_pe` cambia (`benign`→`unknown`), `os_whoami` (`stopping`) senza falso avviso di failure |
| `git diff --check` | 0 | nessun errore di whitespace |

Limiti dell'evidenza 2026-12-31: corpus sintetico autolabeled + 1 binario
OS benigno, nessun malware reale e nessun claim di detection rate; CAPE live
limitato a 3 campioni su VM singola Windows 11 Evaluation, `machine.status`
`failed` in 2/3 per hard timeout CAPE di 320 s, 0 DNS/MITRE osservati; il
primo submit del turno (task #6) e' fallito per VM spenta dopo lo spegnimento
idle di WSL2 ed e' escluso; report batch conservato compresso (`.json.gz`);
7z testato solo su header sintetico, nessun archivio 7z reale; nessun runtime
Aegis nel guest. La GA Kraken 5.0 resta non raggiunta: restano aperti i gate
esterni elencati nella claim matrix.

## 15. Limiti noti e handoff

- Audit avversariale del triage (input vuoti/troncati, estensioni ingannevoli,
  UTF-8 invalido/UTF-16/NUL, commenti/raw string, PE/ELF con conteggi e
  offset estremi, ZIP/TAR/gzip/bzip2/xz con traversal/symlink/speciali/
  cifratura/annidamento/bomb/limiti, nomi controllo-caratteri): difetti
  riproducibili corretti in ownership e coperti da test di regressione.
  In particolare: (1) `_member_scan` non scansiona più come stringhe i byte
  grezzi di un archivio annidato quando scatta il limite di profondità/numero,
  evitando falsi domini/IOC come `deep.txtdeep`; (2) `_triage_c_source` espone
  ora `limits` e `indicators` come gli altri percorsi, quindi il top-level non
  è più `null` per C/C++; (3) nomi file, nomi membro ed evidenze/provenance
  ZIP/TAR sostituiscono i caratteri di controllo senza interpretare HTML;
  (4) fixture deterministiche indipendenti da OS/Python/zlib.
- Probe avversariale temporaneo eseguito su 406 input (tutte le fixture, sei
  mutazioni deterministiche per fixture, header ostili PE/ELF, archivio con
  250 entry, annidamento profondo): 0 eccezioni non gestite, 0 report
  `status="error"` inattesi, tempo massimo osservato 7.5 ms per input, JSON
  serializzabile e invarianti stato/giudizio/rischio rispettate. Probe e log
  sono temporanei e non fanno parte del repository; i casi rappresentativi
  sono fissati nei test.
- Parser PE/ELF/Mach-O, PDF, OLE, archivi e strutturati restano statici e
  bounded; nessun disassembler, decompilatore, preprocessore, rendering,
  esecuzione macro o esecuzione del campione. 7z: l'header non compresso
  (kHeader 0x01, FilesInfo/Name/WinAttrib/EmptyStream/EmptyFile, StreamsInfo)
  viene parsato con entry e traversal; l'header encoded (0x17) resta non
  decodificato con motivo esplicito; la decompressione delle entry non e'
  disponibile senza `pybcj`/MSVC su questo host e non esiste un archivio 7z
  reale testato end-to-end. RAR resta `partial` (header/metadati +
  stringhe/IOC); i formati `partial` dichiarano esattamente i controlli
  mancanti.
- Le fixture sono sintetiche e non etichettate: nessuna stima di
  precision/recall di produzione; ogni score è sperimentale/lab-only. Il
  benchmark 2026-12-31 in `docs/benchmarks/5.0/kraken-file-analysis.md`
  riporta solo metriche diagnostiche su corpus autolabeled + 3 campioni
  CAPE live, senza claim di detection rate.
- Runtime nativo QEMU/KVM Linux: gate reali PASS su WSL2 (runtime, boundary,
  provider in container) documentati in `docs/KRAKEN_CLAIM_MATRIX.md`.
  Guest Windows nativo **BLOCKED** (manca golden image + agente Windows);
  `high_interaction` BLOCKED. CAPE live con guest Windows 11 Evaluation
  gratuito eseguito il 2026-12-30 (task #5 `reported`, hard timeout 320 s,
  evidenza in `docs/benchmarks/5.0/raw/cape-live-2026-12-30/`); runtime Aegis
  nel guest non eseguito.
- La separazione nativa canale telemetria/comandi dell'agent Aegis non
  esiste; la mitigazione richiesta è esterna o richiede modifica
  all'agent, fuori ownership di questa corsia. Handoff con file/linea nella
  sezione 12.
- `docs/KRAKEN_CLAIM_MATRIX.md` e `docs/KRAKEN_DETONATION.md` sono stati
  riconciliati il 2026-12-29/30 con la matrice statica `k5.0-bounded`, la
  distinzione triage statico/osservazione sensori/detonazione nativa o CAPE,
  l'evidenza CAPE live 2026-12-30 e i blocker residui.
- Failure CI fuori ownership da girare agli owner: `axios`/`es-toolkit` high
  (`npm audit` Frontend, GHSA-6746-99mh-37fc, GHSA-26pv-57r2-4g6r,
  GHSA-mc5p-3gj7-h877), step Trivy HIGH/CRITICAL (Supply Chain),
  `pillow 13.0.0` CVE-2026-137940 (`pip-audit`, Kraken Dependency audit).
  Evidenza: run `52149067724` e base `52086106412`; nessuna modifica a
  frontend/lockfile, workflow o requirements in questa corsia.
- `app/static/js/analysis.js` e' stata aggiornata per mostrare descrizione dei
  finding, `summary.statement`, formula/raw/capped e giudizio legacy esplicito;
  template, React/Frontend, migrazioni, router condivisi, `honeypot/**`,
  `rdp/**`, Compose e workflow restano invariati.
