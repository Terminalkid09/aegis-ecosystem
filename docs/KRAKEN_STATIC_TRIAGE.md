# Kraken 5.0 — Triage statico file e sorgenti C/C++ (K4)

Documento del perimetro Kraken. Descrive il triage statico bounded
implementato in `app/services/static_triage.py` e integrato in
`app/services/file_analysis.py::analyze_sample`.

Aggiornamento 2026-12-26 (commit `2de4200`): lexer lineare per sorgenti
C/C++, limiti di tempo/byte/righe, provenienza con colonna/offset, hash
SHA-256 dell'intero campione, errori strutturati `error` e job `failed` con
report conservato. Nessuna modifica a UI Kraken/React, Frontend, Packaging o
Compose.

## Separazione stato / giudizio

Il report separa due fatti che non vanno confusi:

- **stato di analisi** (`analysis_status` e `static_triage.status`):
  `complete` | `partial` | `unsupported` | `error`;
- **giudizio tecnico** (`verdict` e `static_triage.verdict`):
  `indicators_observed` | `no_indicators_in_declared_checks` |
  `inconclusive`.

Il giudizio non è un verdetto antivirus e non usa mai `clean`, `safe` o
`unknown`. `no_indicators_in_declared_checks` dichiara esplicitamente che i
controlli eseguiti non hanno trovato indicatori; non dice che il file è
benigno. Un errore inatteso del motore produce sempre `status="error"` e
`verdict="inconclusive"`, mai `no_indicators_in_declared_checks`: il job
resta `failed` ma conserva il report strutturato.

## Campi del report

Top-level (`analyze_sample`) e sotto `static_triage`:

- `file_type`: `source_c`, `source_c_header`, `source_cpp`,
  `source_cpp_header`, `pe`, `elf`, `zip`, `text`, `binary`, `empty`;
- `analysis_status`, `verdict`, `verdict_reason`, `confidence`,
  `confidence_reason`, `next_step`, `limitations`;
- `sha256` (hash SHA-256 dell'**intero** file, calcolato in streaming anche se
  l'analisi legge solo un prefisso bounded), `size` (dimensione reale del
  file), `error` (`null` oppure messaggio sintetico in caso di errore);
- `static_triage.tool`: `{name: "kraken-static", version: <APP_VERSION>}`;
  `static_triage.engine`: `{name: "kraken-static", version: "k4.1-lexical"}`;
  `report.engine` replica l'engine del triage;
- `static_triage.coverage`: `formats`, `checks` (`name`, `status`
  `ran|skipped|limit`, `detail`), `limits`;
- `static_triage.findings`: regola, categoria, severità, `line`, `column`,
  `offset` (indice carattere nel sorgente UTF-8 decodificato), `end_offset`,
  evidenza (massimo 240 caratteri), descrizione, `source` (`code` o
  `string_literal`) e `provenance` (`kind: "observed"`, metodo, regola,
  riga/colonna/offset);
- `static_triage.network_literals`: URL, domini, IP trovati solo dentro
  string literal (un metodo come `calc.add` non è un dominio);
- `static_triage.network_literal_references`: riferimenti con `type`, `value`,
  `line`, `column`, `offset`, `end_offset`, `provenance: "string_literal"`;
- `static_triage.structure`: `includes`, `include_references` (nome, riga,
  colonna, offset), funzioni e classi (nome, riga, colonna, offset),
  `line_count`, `truncated`, `malformed`;
- `static_triage.summary`: `checks_run`, `checks_limited`, `checks_skipped`,
  `findings_count`, `network_literals_count`, `statement` leggibile e
  `not_an_antivirus_verdict: true`;
- `static_triage.provenance`: `engine`, `method`, `observed`, `inferred`,
  `not_run`, `offset_unit`. I dati osservati sono match lessicali e riferimenti
  con offset; il giudizio, la confidenza e `next_step` sono inferenze dai
  controlli dichiarati;
- `static_triage.unknowns` e `static_triage.next_step`.

## Sorgenti C/C++

Estensioni: `.c`, `.h` (`source_c*`), `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`
(`source_cpp*`). Il percorso è puramente lessicale, locale e bounded:

- limiti: `SOURCE_MAX_BYTES` 2 MiB, `SOURCE_MAX_LINES` 20.000,
  `SOURCE_MAX_SECONDS` 2 s, `MAX_FINDINGS` 100, `MAX_LITERALS` 500,
  `MAX_LITERALS_SCANNED` 2.000, `MAX_STRUCTURE_ITEMS` 50,
  `MAX_NETWORK_REFERENCES` 150. Il superamento di byte/righe, il timeout o il
  taglio di output rendono lo stato `partial` con motivo esplicito e
  `checks`/`limits` aggiornati (incluso il check `time_budget` se scatta il
  limite di tempo);
- un lexer lineare maschera commenti `//` e `/* */`, stringhe e caratteri con
  escape/continuazioni di riga, raw string C++ `R"delim(...)delim"` (con
  prefissi `u8/u/U/L`), e salta gli apostrofi dei separatori numerici C++14
  (`1'000`) preservando newline e offset. Commenti/stringhe non possono
  sbilanciare graffe/parentesi né iniettare falsi match API;
- quote, commenti e raw string non chiusi, NUL, BOM UTF-16 e byte UTF-8 non
  validi rendono `partial`/`inconclusive` con motivo in `structure.malformed`
  e `syntax_consistency: limit`; non vengono presentati come "nessun
  indicatore";
- i pattern rischiosi fissi sono: `command_exec`, `process_injection`,
  `dynamic_loading`, `memory_protection_change`, `network_api`,
  `persistence_api`, `unsafe_string_api`, `file_api`,
  `debugger_or_vm_check`, `crypto_api`; i token sospetti nei literal
  (`xmrig`, `stratum+tcp`, `mimikatz`, `powershell -enc`, ... ) producono
  `suspicious_literal`;
- `#include` viene letto solo da righe di codice (non da commenti/stringhe);
- controlli dichiarati `skipped`: espansione preprocessore,
  compilazione/link, esecuzione. Il modulo non importa processi, filesystem o
  rete (`hashlib`, `re`, `time`, `bisect`, `typing` sono gli unici import);
  non compila, non esegue, non renderizza e non apre connessioni;
- ogni errore imprevisto del motore è catturato in `triage_sample` e
  trasformato in un report `status="error"` / `verdict="inconclusive"` con
  `coverage`, limiti, hash/dimensione se disponibili e `next_step` "do not
  treat as benign"; `run_analysis_job` marca il job `failed` e conserva il
  report (incluso il caso timeout/eccezione con `_error_analysis_report`).

Il campione benigno di riferimento (calcolatrice C++ con `Calculator`,
`add/sub/mul/div`, `main`, `switch`) dà: `file_type=source_cpp`,
`status=complete`, `verdict=no_indicators_in_declared_checks`,
`confidence=medium`, findings vuoti, funzioni/classi/includes con numero di
riga e colonna, coverage con i controlli `ran`/`skipped`, `summary` con
checks eseguiti/non eseguiti/limiti e `next_step` esplicito **"do not treat
as benign"**. In API il report espone `sha256`, `engine`, `size`, `summary`,
`provenance` e i limiti; nessun risultato statico è `clean`/`safe`/`unknown`.

## Altri formati

- **text**: `complete`; lo scan è solo strings/IOC (URL, domini, IP, SHA256,
  email); `indicators_observed` se trova IOC, altrimenti
  `no_indicators_in_declared_checks`; anche in questo caso `next_step` dice
  "do not treat as benign".
- **PE / ELF / ZIP / binary**: `partial` con solo lo scan strings/IOC; il
  parser di formato non esiste in Kraken static; giudizio
  `indicators_observed` se ci sono IOC, altrimenti `inconclusive` con
  `next_step` che indica Aegis deep static o un detonatore isolato. Il file
  non viene eseguito né decompresso in analisi oltre al manifest ZIP già
  esistente.
- **file vuoto**: `unsupported` / `inconclusive`. Il controllo del contenuto
  vuoto precede l'estensione: un `.cpp` vuoto è `file_type=empty`, non
  `source_cpp`/`partial`.

## Contratto di copertura esposto dall'API

`GET /api/v1/ops/analysis-capabilities` include, per l'engine `kraken`, il
blocco `coverage` prodotto da `static_triage.capability_summary()`:

- `engine`: `{name: "kraken-static", version: "k4.1-lexical"}`;
- `complete`: `text`, `source_c`, `source_c_header`, `source_cpp`,
  `source_cpp_header`;
- `partial_strings_only`: `pe`, `elf`, `zip`, `binary`;
- `unsupported`: `empty`;
- `source_extensions`: `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`;
- `checks`: `format_detection`, `c_structure_scan`, `risky_api_scan`,
  `string_literal_scan`, `strings_ioc_extract`;
- `skipped`: `preprocessor_expansion`, `compilation`, `execution`,
  `format_parser`;
- `limits`: `max_source_bytes` (2 MiB), `max_source_lines` (20.000),
  `max_source_seconds` (2), `max_findings` (100), `max_string_literals`
  (500), `max_string_literals_scanned` (2.000), `ioc_scan_bytes` (8 MiB);
- `statuses`: `complete`, `partial`, `unsupported`, `error`;
- `judgments`: `indicators_observed`, `no_indicators_in_declared_checks`,
  `inconclusive`;
- `verdict_note`: il giudizio è tecnico, non un verdetto antivirus.

## Handoff Frontend/UI (nessuna modifica UI in questo passaggio)

La UI Kraken/React/Frontend non è stata modificata. Il contratto additivo da
mostrare quando il branch Frontend verrà riconciliato:

- badge stato con i quattro stati, incluso `error` (non `Completed` fisso);
- `verdict` esplicito per `no_indicators_in_declared_checks` e `inconclusive`,
  senza trasformarli in `unknown`/`not assessed`/`clean`;
- `sha256`, `size`, `engine.name/version`, `tool.version`;
- `summary.checks_run` / `checks_limited` / `checks_skipped`,
  `summary.statement`, limiti (`max_source_seconds`, byte, righe);
- `coverage.checks`, `structure`, findings con riga/colonna/offset/evidenza,
  `network_literals` e `network_literal_references`, `provenance` con
  osservazioni/inferenze/limiti;
- per un job `failed` da errore motore, mostrare il report strutturato
  `error` e il motivo, non "nessun indicatore"; un `.cpp` vuoto resta
  `unsupported`/`inconclusive`.

Dettagli di riconciliazione in `docs/KRAKEN_FRONTEND_HANDOFF.md`.

## Test eseguiti

`tests/unit/test_static_cpp.py` (21 test, +9 rispetto a `ebee3b2`):

- calcolatrice benigna: stato/giudizio/coverage/struttura/tool, confidenza,
  nessun `clean`/`unknown`, nessun dominio IOC falso da `calc.add`,
  `next_step` con `do not treat as benign`; nuovo test su `engine`, `sha256`
  completo, `size`, `limits` con tempo, `summary`, `provenance`;
- fixture minime `.c`, `.h`, `.hpp`: `complete` e
  `no_indicators_in_declared_checks`;
- raw string, commenti, stringhe multilinea e concatenate: mascherate con
  offset preservati; nessun falso finding; indicatore reale successivo con
  riga/colonna/offset/provenance;
- stringa non chiusa, NUL, UTF-16: `partial`/`inconclusive` con
  `malformed`/`syntax_consistency`, mai `no_indicators_in_declared_checks`;
- budget di tempo: `partial` con check `time_budget` e limite dichiarato;
- errore imprevisto del motore: report strutturato `error`/`inconclusive` e
  job `failed` con report conservato;
- hash SHA-256 completo su file oltre il prefisso bounded e limiti
  `SOURCE_MAX_BYTES`; riferimenti network literal con riga/colonna/offset;
- sorgente sintetico con `system`, `strcpy`, `socket`/`connect`,
  `LoadLibraryA`, literal `stratum+tcp ... xmrig`;
- limiti byte/righe, vuoto/binario/PE, `.cpp` vuoto, capability summary,
  testo con/senza indicatori, no-exec/AST (import ammessi: `__future__`, `re`,
  `bisect`, `typing`, `hashlib`, `time`; nessun processo/os/shutil/ctypes/
  tempfile), job reale, presenza campi triage in `analysis.js`.

`tests/unit/test_analysis_engines.py` verifica che `analysis-capabilities`
esponga `coverage` con formati, estensioni, limiti e `verdict_note`.
`tests/unit/test_file_analysis.py` copre upload/analisi/delete/S3/manifest.

Evidenza locale 2026-12-26: `pytest tests/unit/test_static_cpp.py
tests/unit/test_file_analysis.py tests/unit/test_analysis_engines.py -q
--no-cov` → 39 passed; suite completa in `ci_check.sh` (con
`SKIP_PIP_AUDIT=1`) → unit 378 passed/2 skipped, integration 55 passed,
secret scan 185 file 0 finding. `pip_audit -r requirements.txt` →
exit 1, 1 finding `pillow 13.0.0` CVE-2026-137940 (FAIL aperto, non
soppresso).

## Limiti dichiarati

- L'analisi C/C++ è lessicale: niente preprocessore, parsing sintattico
  completo, data flow o compilazione. Macro e `#include` possono nascondere o
  offuscare chiamate reali; per questo il giudizio resta tecnico e mai
  benigno/antivirus.
- Persistenza `detonation`/`aegis` invariata: `_merge_detonation` e lo scan
  Aegis restano quelli esistenti.
- Per i sorgenti C/C++ gli IOC `domains` derivano solo dai literal di
  stringa; identificatori come `calc.add` non sono domini.
- Nessun parser PE/ELF nuovo: il percorso format-specific resta demandato ad
  Aegis deep static (YARA/disassembly) o a un detonatore isolato.
- Nessuna prova browser della nuova vista in questo passaggio (Chrome non
  presente nell'ambiente; UI non modificata); il rendering resta coperto dai
  test sul sorgente JS e dalla suite API esistente.
- `format-specific parser` e alta interazione/VM restano fuori perimetro e
  **BLOCKED** dove richiedono guest/KVM.
