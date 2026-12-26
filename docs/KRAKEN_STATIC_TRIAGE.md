# Kraken 5.0 — Triage statico file e sorgenti C/C++ (K4)

Documento del perimetro Kraken. Descrive il triage statico bounded
implementato in `app/services/static_triage.py` e integrato in
`app/services/file_analysis.py::analyze_sample`.

## Separazione stato / giudizio

Il report separa due fatti che non vanno confusi:

- **stato di analisi** (`analysis_status` e `static_triage.status`):
  `complete` | `partial` | `unsupported` | `error`;
- **giudizio tecnico** (`verdict` e `static_triage.verdict`):
  `indicators_observed` | `no_indicators_in_declared_checks` |
  `inconclusive`.

Il giudizio non è un verdetto antivirus e non usa mai `clean` o `unknown`.
`no_indicators_in_declared_checks` dichiara esplicitamente che i controlli
eseguiti non hanno trovato indicatori; non dice che il file è benigno.

Campi del report (top-level e sotto `static_triage`):

- `file_type`: `source_c`, `source_c_header`, `source_cpp`,
  `source_cpp_header`, `pe`, `elf`, `zip`, `text`, `binary`, `empty`;
- `verdict_reason`, `confidence` e `confidence_reason`;
- `static_triage.tool`: `{name: "kraken-static", version: <APP_VERSION>}`;
- `static_triage.coverage`: `formats`, `checks` (`name`, `status`
  `ran|skipped|limit`, `detail`), `limits`;
- `static_triage.findings`: regola, categoria, severità, riga, offset,
  evidenza (massimo 240 caratteri), descrizione, `source` (`code` o
  `string_literal`);
- `static_triage.network_literals`: URL, domini, IP trovati solo dentro
  string literal (un metodo come `calc.add` non è un dominio);
- `static_triage.structure`: includes, funzioni (nome + riga), classi
  (nome + riga), `line_count`, `truncated`, `malformed`;
- `static_triage.unknowns` e `static_triage.next_step`.

## Sorgenti C/C++

Estensioni: `.c`, `.h` (tipo `source_c*`), `.cpp`, `.cc`, `.cxx`, `.hpp`,
`.hh` (tipo `source_cpp*`). Il percorso è puramente lessicale e bounded:

- massimo 2 MiB (`SOURCE_MAX_BYTES`) e 20.000 righe (`SOURCE_MAX_LINES`);
  oltre la soglia lo stato diventa `partial` con motivo esplicito;
- commenti e string literal vengono mascherati preservando gli offset, poi
  si cercano definizioni di funzioni/classi, `#include` e pattern API fissi;
- i pattern rischiosi sono: `command_exec`, `process_injection`,
  `dynamic_loading`, `memory_protection_change`, `network_api`,
  `persistence_api`, `unsafe_string_api`, `file_api`,
  `debugger_or_vm_check`, `crypto_api`; i token sospetti nei literal
  (`xmrig`, `stratum+tcp`, `mimikatz`, `powershell -enc`, ... ) producono
  `suspicious_literal`;
- controlli dichiarati come `skipped`: espansione preprocessore,
  compilazione/link, esecuzione. Il file non viene mai compilato, eseguito,
  renderizzato né inviato in rete;
- un sorgente sbilanciato (graffe/parentesi, commento non chiuso, alta quota
  di byte UTF-8 non validi) produce stato `partial` e giudizio `inconclusive`
  se non ci sono indicatori.

Il campione benigno di riferimento (calcolatrice C++ con `Calculator`,
`add/sub/mul/div`, `main`, `switch`) dà: `file_type=source_cpp`,
`status=complete`, `verdict=no_indicators_in_declared_checks`,
`confidence=medium`, findings vuoti, funzioni/classi/includes con numero di
riga, coverage con i controlli `ran`/`skipped` e `next_step` esplicito.
Quando i controlli dichiarati non trovano indicatori, `next_step` dice
esplicitamente **"do not treat as benign"** ("no indicators in the declared
static checks only"): l'assenza di indicatori lessicali non è un giudizio di
benignità e la conferma del comportamento richiede Aegis deep static o un
detonatore isolato.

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
  `max_findings` (100), `max_string_literals` (500), `ioc_scan_bytes`
  (8 MiB);
- `judgments`: `indicators_observed`, `no_indicators_in_declared_checks`,
  `inconclusive`;
- `verdict_note`: il giudizio è tecnico, non un verdetto antivirus.

La descrizione dell'engine e il testo in `analysis.html` dichiarano C/C++,
strings/IOC, manifest ZIP, Sigma candidata e che il campione non viene mai
eseguito né compilato.

## UI

`analysis.js` mostra nel sommario `Analysis status` e `File type`; la sezione
Kraken static mostra file type, stato, giudizio, confidenza e motivo,
findings con riga/severità/evidenza, struttura del sorgente, coverage con i
controlli e gli `unknowns`, e usa il badge dello stato (`complete`, `partial`,
`unsupported`, `error`) invece di un badge fisso "Completed". `reportVerdict`
usa il verdetto Aegis/detonazione se presenti, altrimenti il giudizio statico
esplicito. Nessun risultato statico viene etichettato `clean`.

## Test

`tests/unit/test_static_cpp.py` (12 test):

- calcolatrice C++ benigna: stato, giudizio, coverage, struttura, tool,
  confidenza, nessun `clean`/`unknown`, nessun dominio IOC falso da
  `calc.add`, `next_step` con `do not treat as benign` e senza "no further action required";
- sorgente malformato e commento non chiuso: `partial` / `inconclusive`;
- sorgente sintetico con `system`, `strcpy`, `socket`/`connect`,
  `LoadLibraryA`, literal `stratum+tcp ... xmrig`: righe, severità, evidenza,
  provenance e network literal;
- limiti di byte e righe: troncamento, `partial`, `limit` nei checks;
- file vuoto, binario, PE: mai `clean`;
- file vuoto con estensione sorgente `.cpp`: `empty` / `unsupported` /
  `inconclusive`, mai `source_cpp`/`partial`;
- riepilogo `capability_summary()` coerente con formati, estensioni,
  controlli saltati, limiti e giudizi dichiarati;
- file di testo: stato `complete` e IOC espliciti; testo senza indicatori
  con `verdict=no_indicators_in_declared_checks` e `next_step` "do not treat
  as benign";
- sorgente con `system("echo pwned > file")`: nessun file creato e AST del
  modulo senza import di processo (`subprocess`, `os`, ...);
- job reale `run_analysis_job` su calcolatrice: report con stato e giudizio;
- presenza dei campi triage in `analysis.js`.

`tests/unit/test_analysis_engines.py` verifica anche che
`analysis-capabilities` esponga `coverage` con formati, estensioni, limiti e
`verdict_note`.

Comandi: `pytest tests/unit/test_static_cpp.py tests/unit/test_analysis_engines.py -q --no-cov`.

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
- Nessuna prova browser della nuova vista (Chrome non presente
  nell'ambiente); il rendering è coperto da test sul sorgente JS e dalla suite
  API esistente.
