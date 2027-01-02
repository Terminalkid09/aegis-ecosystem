# Kraken 5.0 — benchmark analisi file (statico + CAPEv2 live) — 2026-12-31

Corsia `5.0/par-kraken-analysis` (commit locali, nessun push/merge/tag/deploy).
Motore statico `kraken-static` `k5.0-bounded`, metodologia
`kraken-static-evidence-v2` (`2.0`); adapter CAPEv2 `1.1`; layer
`kraken-dynamic-assessment-v1` (`1.0`) e `kraken-hybrid-assessment-v1` (`1.0`).
**Aggiornamento 2026-12-31 (sera):** aggiunti assessment dinamico, verdetto
ibrido con confidence e spiegazioni, 3 nuovi campioni live in
`raw/file-analysis-dynamic-2026-12-31/` (§2.1) e i due confronti interpretati
in §3.1–3.4. I 3 report del mattino sono stati ri-normalizzati con il codice
finale (§3.2); i file catturati live restano invariati.

Ambito: corpus sintetico + EICAR + un binario di sistema benigno per il triage
statico; 3 campioni dello stesso corpus eseguiti in sequenza su CAPEv2 live
(guest Windows 11 Enterprise Evaluation in WSL2). **Corpus autolabeled e
sintetico: i numeri di qualità sono diagnostici e non sono un claim di
detection rate di produzione né un verdetto antivirus.**

Raw: `docs/benchmarks/5.0/raw/file-analysis-2026-12-31/` (`manifest.json`,
`static-results.json`, `cape-live-results.json`, `benchmark-results.json`,
`post-run-renormalization.json`, `cape-live/<id>/`, `cape-live-run.log`) e
`docs/benchmarks/5.0/raw/file-analysis-dynamic-2026-12-31/` (nuova run live-only:
`cape-live-results.json`, `post-run-renormalization.json`, `cape-live/<id>/`,
`cape-live-run.txt`). Nessun byte di campione è persistito: i manifest e i
record contengono solo SHA-256, dimensione, etichetta e provenienza.

## Criteri comuni (stessi per Kraken e baseline CAPEv2)

CAPEv2 non pubblica una suite di benchmark propria; la baseline sono i campi
nativi dello stesso report CAPE (`malscore`, `signatures`, processi, stato
macchina, durata, dimensione report). Kraken e baseline CAPEv2 sono valutati
sugli stessi campioni con questi criteri:

1. **Decisione**: Kraken statico `verdict` (`indicators_observed` /
   `no_indicators_in_declared_checks` / `inconclusive`) e score/band;
   Kraken adapter CAPE: score 0–100 derivato da `malscore` 0–10 (×10; soglie
   `>=7.0 malicious`, `>=3.0 suspicious`, `>0 unknown`, `0 benign`) e verdetto
   mappato; baseline CAPE nativa: `malscore` e soglia equivalente `>=3.0`
   come "flagged". Sopra l'adapter, l'**assessment dinamico** rivede il
   verdetto in modo fail-closed (separa signature comportamentali da
   artifact-only, tiene `raw_verdict`/`adjusted`/`confidence`/`reasons`/
   `limits`) e l'**assessment ibrido** fonde statico + dinamico in
   `malicious | suspicious | unknown | benign` con confidence e segnali.
2. **Score disponibile**: presenza di uno score numerico e relativa
   metodologia.
3. **Copertura evidenze**: check eseguiti, finding di codice/formato per lo
   statico; signature, processi, DNS, MITRE, behavior per il dinamico; per
   CAPE nativo i campi del report.
4. **Spiegabilità**: `verdict_reason`, `explanation`, `limits`, spiegazione
   per finding e contributori per Kraken; per CAPE nativo i campi grezzi.
5. **Latenza**: tempo di analisi statica (`perf_counter`, singolo processo) e
   tempo adapter live end-to-end (include polling e attesa guest); durata CAPE
   nativa da `info.duration`.
6. **Affidabilità**: stato macchina, evidenza di esecuzione, assenza di
   lookup hash, rumore IOC, casi `failed`/timeout.
7. **Coerenza decisionale**: direzione attesa rispetto all'etichetta del
   fixture (positivo per i sospetti, pulito per i benigni) e presenza di una
   spiegazione esplicita quando il verdetto viene rivisto. È una regressione
   diagnostica qualitativa su 3+3 campioni, non un tasso di rilevamento.

## 1. Benchmark statico (28 campioni)

Ambiente: Windows 11, Python 3.15.2, pytest 9.2.0; corpus: 14 `suspicious`,
9 `benign` (8 sintetici + `C:\Windows\System32\whoami.exe`, 98.304 B),
1 `artifact` (stringa EICAR standard), 1 `borderline` (header 7z), 3
`unknown` (OLE magic, blob binario, file vuoto).

Comando:

```bash
cd services/kraken
python scripts/k5_file_benchmark.py --out-dir ../../docs/benchmarks/5.0/raw/file-analysis-2026-12-31
```

Sintesi misurata (`static-results.json`, summary):

| Metrica | Valore |
|---|---|
| Campioni | 28 |
| Tempo totale / media / mediana / p95 / max | 219.145 ms / 7.827 ms / 0.513 ms / 7.095 ms / 177.776 ms |
| Verdetti | `indicators_observed` 16, `no_indicators_in_declared_checks` 9, `inconclusive` 3 |
| Fasce di rischio | `critical` 5, `high` 5, `moderate` 4, `low` 2, `not_assessed` 12 |
| Matrice autolabeled (14 sospetti / 9 benigni) | TP 14, FN 0, FP 0, TN 9; precision 1.0, recall 1.0, F1 1.0 (diagnostico, corpus sintetico) |
| EICAR | rilevato (`eicar_test_string`, score 10, band `low`) |
| Finding da codice/regole | 30 finding in 7 campioni (sorgenti e membri archivio) |
| Campioni con ≥1 finding / con score | 15 / 16 |
| Spiegazioni di rischio presenti | 28/28 |
| Check distinti eseguiti | 26 (`format_detection`, `language_detection`, `language_structure_scan`, `risky_api_scan`, `string_literal_scan`, `structured_rule_scan`, `pe_header_parse`, `pe_section_scan`, `pe_import_scan`, `strings_ioc_extract`, `elf_*`, `macho_*`, `pdf_*`, `7z_header_verify`, `archive_safety_checks`, `container_structure_scan`, `member_format_triage`, `eicar_test_string_scan`, ...) |
| Lookup hash | `hash_lookup_performed=false` (nessuna reputazione hash: si analizzano codice, header, import, stringhe, strutture e membri) |
| Cartelle/archivi con `folder_tree` | 7 campioni; 10 membri con deep triage |
| Esito `whoami.exe` | `no_indicators_in_declared_checks`, 0 finding, nessuno score (era FP prima dei fix sotto) |

Dettaglio per campione (score/band e finding; `code` = finding con
`source=code`; `ms` = tempo misurato):

| ID | Tipo | Label | Verdetto | Score/band | Finding (code) | Ms | Note |
|---|---|---|---|---:|---|---:|---|
| `benign_pe` | pe | benign | no_indicators | — | 0 | 0.464 | fixture PE benigna |
| `suspicious_pe` | pe | suspicious | indicators_observed | 100/critical | 8 (0) | 0.354 | injection, command_exec, dynamic_loading, network_api, literal |
| `suspicious_elf` | elf | suspicious | indicators_observed | 46/moderate | 2 (0) | 0.202 | segmento W+X, LD_PRELOAD |
| `suspicious_macho` | macho | suspicious | indicators_observed | 54/high | 3 (0) | 0.150 | segmento W+X, dylib/rpath sospetti |
| `suspicious_python` | source_python | suspicious | indicators_observed | 69/high | 4 (4) | 3.055 | os.system, subprocess, eval, requests |
| `suspicious_javascript` | source_javascript | suspicious | indicators_observed | 99/critical | 4 (3) | 0.986 | child_process, eval, fetch |
| `suspicious_shell` | source_shell | suspicious | indicators_observed | 55/high | 3 (3) | 0.394 | curl\|sh, crontab |
| `suspicious_powershell` | source_powershell | suspicious | indicators_observed | 59/high | 3 (3) | 0.562 | IEX DownloadString, Run key |
| `suspicious_batch` | source_batch | suspicious | indicators_observed | 94/critical | 4 (3) | 0.153 | powershell -enc, certutil |
| `suspicious_pdf` | pdf | suspicious | indicators_observed | 67/high | 2 (0) | 177.776 | JavaScript/OpenAction (primo parse PDF, include import pypdf) |
| `benign_pdf` | pdf | benign | no_indicators | — | 0 | 1.827 | fixture benigna |
| `ooxml_macro_docm` | zip | suspicious | indicators_observed | 33/moderate | 1 (0) | 13.571 | `ooxml_macro_present`, folder tree 3 membri |
| `malicious_zip_traversal_symlink` | zip | suspicious | indicators_observed | 39/moderate | 2 (0) | 0.773 | traversal + symlink, folder tree |
| `malicious_tar_gz` | gzip | suspicious | indicators_observed | 39/moderate | 3 (0) | 0.998 | traversal + symlink, folder tree |
| `benign_zip` | zip | benign | no_indicators | — | 0 | 0.209 | folder tree, 0 finding |
| `seven_zip_header_valid` | 7z | borderline | inconclusive | — | 0 | 0.098 | header valido senza entry; parser header non compresso testato su fixture con nomi |
| `ole_magic` | ole | unknown | indicators_observed | 4/low | 0 | 3.567 | solo magic OLE + URL literal |
| `binary_blob` | binary | unknown | inconclusive | — | 0 | 0.611 | binario non identificato |
| `benign_python` | source_python | benign | no_indicators | — | 0 | 0.297 | sorgente benigno |
| `benign_shell` | source_shell | benign | no_indicators | — | 0 | 0.099 | sorgente benigno |
| `benign_batch` | source_batch | benign | no_indicators | — | 0 | 0.115 | sorgente benigno |
| `eicar` | text | artifact | indicators_observed | 10/low | 1 (0) | 0.229 | `eicar_test_string` |
| `folder_bundle_zip` | zip | suspicious | indicators_observed | 100/critical | 16 (7) | 2.873 | folder tree 4 file/3 cartelle, 3 membri deep-scanned, max member 100 |
| `folder_bundle_targz` | gzip | suspicious | indicators_observed | 100/critical | 16 (7) | 1.917 | come sopra su TAR.GZ |
| `folder_benign_zip` | zip | benign | no_indicators | — | 0 | 0.632 | folder tree 2 file, 1 deep-scanned, 0 finding |
| `benign_text` | text | benign | no_indicators | — | 0 | 0.110 | testo semplice |
| `empty_file` | empty | unknown | inconclusive | — | 0 | 0.028 | file vuoto |
| `os_whoami` | pe | benign | no_indicators | — | 0 | 7.095 | `whoami.exe` reale 98.304 B |

Cartella di esempio (`folder_bundle_zip`): `archive.folder_tree` schema
`kraken.archive_tree.v1`, `root.verdict=indicators_observed`,
`root.files=4`, `root.members_deep_scanned=3`, `root.max_member_score=100`,
cartelle `bin` (`run.sh` score 55/high), `docs` (testo, `not_assessed`), `src`
(`loader.py` score 69/high), `dropper.exe` integrato nel conteggio finding
(16 totali, 7 da codice). `folder_benign_zip` resta pulito.

### Fix di affidabilità emersi dal benchmark

- Prima dei fix, `whoami.exe` risultava `indicators_observed` score 25
  (`moderate`) per `privilege_api` (`AdjustTokenPrivileges`),
  `debugger_or_vm_check` (`GetTickCount`, `QueryPerformanceCounter`) e tre IOC
  rumorosi (`5.1.0.0`, `whoami.pdb`, `Microsoft.Windows.Filesystem.WhoAmI`).
  Correzioni: regole import PE a bassa specificità (`privilege_api`,
  `debugger_or_vm_check`, `process_enumeration`) richiedono corroborazione
  (regola ripetuta o altro finding import forte); rimossi gli import timing
  ubiquitari; `.pdb` e suffissi CamelCase da manifest esclusi dai domini;
  quadruple versione `x.y.0.0`/`0.x.x.x` escluse dagli IP. `whoami.exe` ora
  non ha finding né letterali di rete.
- `suspicious_pe` (fixture PE sintetica non eseguibile) e' stato rilevato
  dallo statico ma non eseguito da CAPE: il report live e il fix di
  normalizzazione sono descritti sotto.

## 2. Benchmark CAPEv2 live (3 campioni)

Ambiente: CAPEv2 in WSL2 Ubuntu 24.04 (`/opt/CAPEv2`), API
`http://127.0.0.1:8100`, result server `192.168.122.1:2042`, libvirt rete
`default` (`virbr0`), guest Windows 11 Enterprise Evaluation 25H2
(`cuckoo1`, 4 vCPU, 4 GiB, 60 GiB, `192.168.122.105`, CAPE Agent 0.27,
snapshot `cape_clean`). Guest gratuito gia' presente nel lab; nessun servizio
a pagamento.

Stato del lab al riavvio: dopo lo spegnimento idle di WSL2 la VM `cuckoo1`
era `shut off` e la rete libvirt `default` risultava `inactive` (bridge
`virbr0` residuo). Riparazione runtime: rimozione del bridge residuo,
`virsh net-start default`, `virsh snapshot-revert cuckoo1 cape_clean --running`,
`systemctl restart cape cape-processor cape-rooter cape-web` (log
`Loaded 1 machine`). Il primo submit di questo turno (task #6) e' fallito
con `failed_analysis` per VM spenta e non e' conteggiato; la run valida e'
tasks #7, #8, #9.

Adapter: `scripts/k5_file_benchmark.py --cape-live --cape-timeout 420
--cape-poll-interval 3` con `DETONATION_ENABLED=true`,
`DETONATION_PROVIDER=cape`, `CAPE_URL=http://127.0.0.1:8100`,
`CAPE_MACHINE=cuckoo1`, `DETONATION_TIMEOUT_S=420`, `CAPE_POLL_INTERVAL_S=3`.
Esecuzione sequenziale, un campione alla volta, VM singola; 3/3 adapter
`completed`, tempo totale adapter **692.605 s** (media 230.868 s).

| ID | Label | SHA-256 (campione) | Statico Kraken | CAPEv2 nativo (report) | Kraken adapter (live) |
|---|---|---|---|---:|---|
| `suspicious_batch` (`suspicious_batch.bat`, 90 B) | suspicious | `6e367a60…bfc7` | `indicators_observed`, 94/critical, 4 finding (3 code), 0.153 ms | task #7, `malscore` 10.0, 26 signature, 10 processi, 0 DNS, 0 MITRE, machine `failed`, durata 387 s, report 19.237.320 B (gzip 538.138 B), chiave `238b9f48…2e11` | `completed`, 412.086 s, verdict `malicious`, score 100 (`score_available=true`), `verdict_reason`/`explanation`/`limits` presenti |
| `suspicious_pe` (`suspicious_pe.exe`, 1.024 B) | suspicious | `30fb10a6…45ae` | `indicators_observed`, 100/critical, 8 finding (0 code), 0.354 ms | task #8, `malscore` 0.0, 1 signature (`invalid_authenticode_signature`), 0 processi, 0 DNS, 0 MITRE, machine `failed`, durata 127 s, report 71.795 B (chiave `1ce45070…6227`) | live: `completed`, 135.325 s, `benign` score 0; **post-fix**: `unknown` score 0 (downgrade da `benign`, motivo esplicito) |
| `os_whoami` (`whoami.exe`, 98.304 B) | benign | `23240ef9…6cd3` | `no_indicators_in_declared_checks`, nessuno score, 0 finding, 7.095 ms | task #9, `malscore` 2.7, 7 signature, 1 processo (`whoami.exe` 1716), 0 DNS, 0 MITRE, machine `stopping`, durata 134 s, report 219.614 B (chiave `6b679bad…ecde`) | `completed`, 145.194 s, verdict `unknown`, score 27 (`score_available=true`); post-fix `stopping` non e' piu' segnalato come failure |

Dettaglio CAPE:

- `suspicious_batch`: 26 signature tra cui `powershell_command_suspicious`,
  `script_tool_executed`, `creates_suspended_process`,
  `resumethread_remote_process`, `terminates_remote_process`,
  `unbacked_api_resolution`, `unbacked_library_load`,
  `unbacked_memory_protection_alteration`, `amsi_enumeration`,
  `antivm_checks_available_memory`; processi osservati inclusi `cmd.exe`
  (2180, 2664), `powershell.exe` (6620), `WmiPrvSE.exe` (5444), piu' processi
  di sistema. La VM ha di nuovo colpito l'hard timeout CAPE di 320 s
  (`info.machine.status=failed`, durata 387 s) dopo aver prodotto il report.
- `suspicious_pe`: il PE sintetico non e' eseguibile; CAPE non osserva
  processi e assegna `malscore` 0.0 con 1 signature; il guest riporta
  `failed`. Assenza di attivita' non equivale a benigno: con il codice finale
  la normalizzazione declassa `benign` a `unknown` (score 0,
  `score_available=true`, spiegazione in `verdict_reason`/`explanation`).
  Evidenza: `renormalized-result.json` e `post-run-renormalization.json`;
  `adapter-result.json` catturato live resta invariato.
- `os_whoami`: CAPE osserva 1 processo (`whoami.exe`) e 7 signature
  (`static_pe_pdbpath`, `antidebug_setunhandledexceptionfilter`,
  `language_check_registry`, `pe_tls_callbacks`,
  `packer_unknown_pe_section_name`, `invalid_authenticode_signature`,
  `pe_compile_timestomping`), `malscore` 2.7 → score 27, verdict `unknown`
  (sotto la soglia `suspicious` 3.0). `machine.status=stopping` e' lo stato di
  spegnimento normale dopo analisi completata (`Completed analysis
  successfully` nel log CAPE); il codice finale non lo tratta come failure.
- Sul totale CAPE live: 34 signature, 11 processi, 0 record DNS, 0 tecniche
  MITRE, 0 retry lifecycle (il retry su errori transitori e' coperto da test
  unitario con due HTTP 503). Il campo `command_line` da `processtree` non era
  presente nei report CAPE di questa run (nessun processo lo espone).

## 2.1 Nuova run live 2026-12-31 (3 campioni live-only)

Dopo il primo riavvio della VM sullo snapshot `cape_clean`, la stessa VM
Windows 11 e lo stesso adapter sono stati usati in sequenza su 3 nuovi
fixture `.bat` **live-only** (non presenti nel corpus statico dei 28, quindi
per loro non esiste una riga statica e `hybrid_assessment.static` è `null`):
`benign_batch_run` (label `benign`, 61 B),
`network_probe_batch` (label `benign`, 184 B),
`persistence_batch` (label `suspicious`, 304 B). Comando:

```bash
DETONATION_ENABLED=true DETONATION_PROVIDER=cape \
CAPE_URL=http://127.0.0.1:8100 CAPE_MACHINE=cuckoo1 \
CAPE_POLL_INTERVAL_S=3 DETONATION_TIMEOUT_S=420 \
python scripts/k5_file_benchmark.py \
  --out-dir ../../docs/benchmarks/5.0/raw/file-analysis-dynamic-2026-12-31 \
  --cape-live --cape-timeout 420 --cape-poll-interval 3
```

**3/3 adapter `completed`, 0 retry lifecycle, 1019.575 s totali** (task
CAPEv2 #10, #11, #12; `machine_status=stopping` in 3/3, non `failed`).

| ID | Label | SHA-256 (inizio) | Task / adapter | CAPEv2 nativo | Assessment dinamico | Ibrido (statico assente) |
|---|---|---|---|---|---|---|
| `benign_batch_run` | benign | `d200de75…c767c` (61 B) | #10, 341.601 s (CAPE 334 s) | `malscore` 4.4 → score 44; 6 signature, 3 processi, 2 comandi, 902 API, 4 MITRE, 0 DNS | `suspicious` (raw invariato), high 90 | `suspicious`, medium 69; 6 behavioral / 0 artifact |
| `network_probe_batch` | benign | `fc5ffed9…a6ac3` (184 B) | #11, 336.556 s (CAPE 326 s) | `malscore` 6.1 → score 61; 9 signature, 5 processi, 5 comandi, 1353 API, 5 MITRE, 0 DNS, 2 file | `suspicious` (raw invariato), high 90 | `suspicious`, medium 69; 9 behavioral / 0 artifact |
| `persistence_batch` | suspicious | `fac7e5b8…6f0fa` (304 B) | #12, 341.418 s (CAPE 331 s) | `malscore` 10.0 → score 100; 17 signature, 9 processi, 7 comandi, 2173 API, 9 MITRE, 3 registry write, 1 servizio | `malicious` (raw confermato), high 90 | `malicious`, high 90; 17 behavioral / 0 artifact |

Evidenza comportamentale nuova (normalizzata e spiegata, assente nei 3
report del mattino):

- `benign_batch_run`: comandi `cmd.exe /K …\\benign_batch_run.bat` e `whoami`;
  6 signature comportamentali (anti-debug, language check, privilege
  elevation, Windows utilities, hardware profiling); 4 tecniche MITRE.
- `network_probe_batch`: comandi `nslookup example.com`, `ping -n 1 example.com`,
  `PING.EXE`, `curl -s -m 10 http://example.com/ -o …\\kraken_probe.html`;
  file tracciati `kraken_nslookup.txt` e `kraken_ping.txt`; 9 signature
  comportamentali e 5 MITRE. **Nessun record DNS/TCP/UDP nel report CAPE**
  nonostante i comandi di rete: il lab non ha catturato traffico (probabile
  egress isolato/bloccato o mancata risoluzione), quindi la copertura di rete
  resta un limite del lab, non un dato positivo.
- `persistence_batch`: `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run
  /v KrakenBench …`, `schtasks /Create /SC ONCE /TN KrakenBench /TR "cmd.exe
  /c echo kraken" …`, `reg query …`; 3 registry write, 1 servizio, processi
  `creates_suspended_process`/`resumethread_remote_process`/`terminates_remote_process`,
  signature `persistence_autorun_tasks` e `suspicious_command_tools`, file
  tracciati `Schedule Work` e `KrakenBench`, 17 signature comportamentali e 9
  MITRE.
- Totali run: 32 signature (tutte classificate comportamentali), 17 processi,
  14 comandi, 4428 chiamate API, 18 tecniche MITRE, 4 file tracciati, 0 record
  DNS. Il record live `cape-live-results.json` conserva i valori catturati
  (incluso `hybrid_assessment.confidence_score=90` per i due `suspicious`);
  `renormalized-result.json` e `post-run-renormalization.json` applicano il
  codice finale (cap a 69 per confidence ibrida `medium`).

Lettura onesta: il fixture `persistence_batch` è confermato `malicious` da
CAPEv2 nativo (10.0), assessment e ibrido, con evidenza concreta di
persistenza. I due fixture etichettati `benign` sono invece segnalati
`suspicious` da CAPEv2 (4.4 e 6.1) e l'assessment **non li assolve**: le
signature comportamentali di utility dual-use Windows (`uses_windows_utilities`,
`antidebug_*`, `queries_locale_api`, `hardware_id_profiling`, ecc.) restano
segnale alto/medio e vengono ereditate. È un falso positivo rispetto
all'etichetta sintetica, non nascosto: l'assessment non cancella il segnale
del provider senza una regola esplicita; la taratura dei falsi positivi da
utility dual-use è un limite aperto (§4).

## 3. Confronto con gli stessi criteri (snapshot live del mattino)

> Questa tabella è lo snapshot dei 3 campioni catturati live prima
dell'aggiornamento dell'assessment. Per i valori correnti dopo
ri-normalizzazione e per i 3 nuovi campioni live vedi §3.1–3.4; i file
`adapter-result.json` catturati restano invariati.

| Criterio | Kraken statico (28) | Kraken adapter CAPE (3 live) | Baseline CAPEv2 nativo (3 live) |
|---|---|---|---|
| Decisione | 16 `indicators_observed`, 9 `no_indicators`, 3 `inconclusive`; 14/14 sospetti rilevati, 9/9 benigni puliti, EICAR rilevato | `malicious` 1 (`suspicious_batch`), `unknown` 2 post-fix (`suspicious_pe` score 0, `os_whoami` score 27); `suspicious_pe` live era `benign` | `malscore` 10.0 (`suspicious_batch`), 0.0 (`suspicious_pe`, non eseguito), 2.7 (`os_whoami`); flagged ≥3.0: 1/3 |
| Score disponibile | 16/28 (solo con indicatori; `not_assessed` altrove, mai 0 "sicuro") | 3/3 (`score_available=true`), 0–100 con `score_methodology` | 3/3 `malscore` 0–10; nessuna metodologia esplicita nel report |
| Copertura evidenze | 26 check distinti, 30 finding di codice/regole in 7 campioni, 10 membri deep-scanned, 7 folder tree | 34 signature, 11 processi, 3 `verdict_reason`, 3 `explanation`, 3 `limits`, `evidence_counts` per campione | report CAPE grezzi (13–14 chiavi; 19.2 MB per il batch), signature e processi, 0 DNS/MITRE |
| Spiegabilità | 28/28 `risk.explanation`, spiegazione per finding, `contributors` con bonus categorie/letterali | `signature_names`, `score_methodology`, `verdict_reason`, `explanation`, `limits` in 3/3 | nessun verdetto testuale: solo `malscore` + signature/behavior grezzi |
| Latenza | 219.145 ms totali; mediana 0.513 ms; max 177.776 ms (PDF) | 692.605 s totali (media 230.868 s; range 135–412 s); overhead adapter vs durata CAPE ≈ 44.6 s | `info.duration` 127/134/387 s (somma 648 s) |
| Affidabilità | nessun lookup hash; corroborazione import PE e filtri IOC; 3 `inconclusive` dichiarati | `machine_status=failed` 2/3 (hard timeout CAPE 320 s), `stopping` 1/3; 0/3 DNS e 0/3 MITRE; `suspicious_pe` declassato post-fix | 2/3 macchine in `failed` per hard timeout; `suspicious_pe` non eseguibile; `whoami` riceve 2.7 da signature PE-statiche |

Differenze principali nei risultati (stessi campioni):

- **`suspicious_batch`**: entrambi concordano sul sospetto (statico 94
  `critical`, CAPE 100 `malicious`). Lo statico vede il codice (`powershell
  -enc`, `certutil`); CAPE conferma l'esecuzione reale (26 signature, 10
  processi, `powershell.exe`), ma impiega 412 s contro 0.153 ms.
- **`suspicious_pe`**: risultati opposti (statico 100 `critical` vs CAPE
  `malscore` 0.0). Il PE sintetico non e' eseguibile nel guest: CAPE non
  produce evidenza di esecuzione; il fix declassa il verdetto a `unknown` e
  registra il limite. Lo statico vede header/import/stringhe che il dinamico
  non puo' osservare.
- **`os_whoami`**: statico pulito, CAPE `unknown` 27 (2.7/10) per signature
  PE-statiche (`pe_tls_callbacks`, `packer_unknown_pe_section_name`,
  `static_pe_pdbpath`, ...). Nessuno dei due lo dichiara malevolo; CAPE assegna
  comunque uno score >0, lo statico no.
- **Scala non confrontabile**: lo score Kraken v2 e' una somma pesata di
  evidenze con bonus multi-segnale (0–100, bande sperimentali), lo score
  adapter e' `malscore × 10`; vanno confrontati presenza/assenza di
  rilevazione, copertura e spiegabilità, non il valore assoluto.

## 3.1 I due confronti: cosa misurano (e cosa no)

I risultati di questo documento vanno letti come **due confronti separati**,
perché cambiano le evidenze a disposizione:

1. **Confronto A — Kraken statico (solo) vs baseline CAPEv2 nativo**, sugli
   stessi campioni. Kraken statico legge solo i byte (header, import, codice,
   stringhe, struttura); CAPEv2 esegue il file in una VM e produce `malscore`,
   processo e comportamento. Misura la **complementarità**: cosa vede chi non
   esegue e cosa vede chi esegue, con latenza e affidabilità molto diverse.
2. **Confronto B — Kraken adapter + assessment dinamico/ibrido vs CAPEv2
   nativo sugli stessi report/evidenze**. Entrambi partono dallo stesso report
   CAPEv2: la differenza è il **livello di decisione e spiegazione** (mapping
   score, separazione signature comportamentali/artifact-only, fail-closed su
   macchina fallita o non esecuzione, confidence con motivi, fusione con lo
   statico, MITRE/process tree/comandi/API strutturati, limiti espliciti).
   Misura se lo stesso dato grezzo viene trasformato in una decisione più
   coerente e spiegabile.

Nota chiave: Kraken **non** ha un motore sandbox alternativo a CAPEv2. Non
può "battere" CAPEv2 su comportamento che CAPEv2 non ha osservato; può
migliorare l'interpretazione dello stesso report, la fusione con lo statico e
la trasparenza del verdetto.

## 3.2 Confronto A e B sui 3 report del mattino (post-renormalizzazione)

Valori finali da `raw/file-analysis-2026-12-31/post-run-renormalization.json`
e dai `renormalized-result.json`; i catturati live restano in
`adapter-result.json`.

| ID (label) | Kraken statico (Confronto A) | CAPEv2 nativo (Confronto A) | Assessment dinamico Kraken (Confronto B) | Ibrido Kraken (Confronto B) |
|---|---|---|---|---|
| `suspicious_batch` (suspicious) | `indicators_observed`, 94/critical, 4 finding (3 code), 0.153 ms | `malscore` 10.0 → flagged/malicious; 26 signature, 10 processi, 0 DNS/MITRE; machine `failed`; 387 s; report 19.2 MB | `malicious` 100, invariato; high 70; 26 behavioral / 0 artifact; 16 comandi, 19035 API, 16 MITRE | `malicious`, high 70 (statico + dinamico corroborano) |
| `suspicious_pe` (suspicious) | `indicators_observed`, 100/critical, 8 finding (0 code), 0.354 ms | `malscore` 0.0 (non eseguito); 1 signature (`invalid_authenticode_signature`), 0 processi, machine `failed`; 127 s; report 71.795 B | `unknown` 0, low 0 (raw `benign` → `unknown`); 0 behavioral / 1 artifact; 0 processi, 0 comandi, 0 API, 3 MITRE | `suspicious`, medium 55 (statico `critical` + dinamico `unknown`; il dinamico non assolve) |
| `os_whoami` (benign) | `no_indicators_in_declared_checks`, 0 finding, 7.095 ms | `malscore` 2.7 (unknown); 7 signature (2 behavioral / 5 artifact), 1 processo, 0 DNS/MITRE, machine `stopping`; 134 s; report 219.614 B | `benign` 55, medium 55 (raw `unknown` → `benign`); 2 behavioral / 5 artifact; 1 processo, 124 API, 9 MITRE | `benign`, medium 55 (statico pulito + esecuzione osservata senza segnali behavioral medium/high) |

Come leggere i due confronti su questi 3 campioni (tutti sintetici, quindi
solo regressione diagnostica):

- **Confronto A**: lo statico prende 2/2 fixture sospetti (batch 94, PE 100) e
  resta pulito su `whoami.exe`, in millisecondi; CAPEv2 nativo segnala 1/3
  (`suspicious_batch` 10.0), non esegue il PE sintetico (0.0) e assegna 2.7 a
  `whoami` per signature PE-statiche. Lo statico vede un PE non eseguibile che
  il sandbox non può vedere; CAPEv2 vede l'esecuzione reale del batch
  (`powershell.exe`, 10 processi) che lo statico non può vedere. Nessuno dei
  due sostituisce l'altro; il confronto mostra complementarità, non una
  classifica di detrazione.
- **Confronto B**: a parità di report CAPEv2, la baseline nativa "flagged"
  solo 1/3 (`malscore >= 3.0`) e mappa `suspicious_pe` a `benign`; l'assessment
  dinamico separa le 5 signature artifact-only di `whoami` dalle 2
  comportamentali, tiene `suspicious_pe` a `unknown` perché la macchina è
  `failed`, non ci sono processi e l'unica signature è artifact-only, e
  mantiene `suspicious_batch` `malicious`. L'ibrido aggiunge lo statico e
  porta la direzione attesa a 3/3 (positivo per i due sospetti, pulito per il
  benigno), con confidenza e motivi espliciti; l'assessment dinamico da solo
  ne risolve 2/3 e lascia `suspicious_pe` volutamente `unknown`. In sintesi,
  "supera CAPEv2" qui significa **decisione coerente e spiegabile sulle stesse
  evidenze** (3/3 ibrido contro 1/3 flagged nativo), non un tasso di
  rilevamento superiore né una prova su malware reale.

## 3.3 Confronto B sulla nuova run live (3 campioni live-only)

| ID (label) | CAPEv2 nativo | Assessment dinamico Kraken | Ibrido Kraken | Esito sulla direzione attesa |
|---|---|---|---|---|
| `persistence_batch` (suspicious) | 10.0 flagged/malicious; 17 signature, 9 processi | `malicious` 100, high 90 (raw confermato) | `malicious`, high 90 | confermato dalle tre viste; evidenza di persistenza (Run key, scheduled task, registry write) |
| `benign_batch_run` (benign) | 4.4 flagged/suspicious; 6 signature | `suspicious` 44, high 90 (raw invariato) | `suspicious`, medium 69 | falso positivo rispetto all'etichetta: signature dual-use Windows ereditate |
| `network_probe_batch` (benign) | 6.1 flagged/suspicious; 9 signature | `suspicious` 61, high 90 (raw invariato) | `suspicious`, medium 69 | falso positivo rispetto all'etichetta; comandi di rete visibili ma 0 record DNS |

Questa run impedisce una lettura trionfalistica: l'arricchimento rende il
report più ricco e spiegabile (process tree, comandi, registry write, MITRE,
API, limiti) e l'ibrido non è peggiore della baseline, ma **non riduce i falsi
positivi di CAPEv2 su utility dual-use**; il valore aggiunto va cercato nella
qualità della decisione e nella fusione con lo statico, non in un nuovo
rilevatore. La run live-only non aveva riga statica (`static: null`), quindi
l'ibrido qui è solo dinamico con confidenza declassata a medium.

## 3.4 Perché i due confronti non vanno fusi

- Il Confronto A risponde a "quanto è utile il triage statico accanto a un
  sandbox?" (velocità, file non eseguibili, copertura codice/formato).
- Il Confronto B risponde a "quanto è utile il layer Kraken sopra lo stesso
  report CAPEv2?" (verdetto, confidenza, spiegabilità, fusione, fail-closed).
- Sommare i due in un unico numero di "vittoria" nasconderebbe che il secondo
  eredita tutti i limiti del primo: se CAPEv2 non vede traffico DNS o produce
  signature rumorose, l'assessment non può inventare evidenza mancante.

## 4. Limiti

- Corpus sintetico, autolabeled, un solo binario OS benigno (`whoami.exe`);
  nessun malware reale, nessuna famiglia malware, nessun claim di precisione o
  recall di produzione; la matrice TP/FP/TN/FN serve solo come regressione
  diagnostica dei fixture. I 3 nuovi campioni live-only (61–304 B) sono fixture
  sintetici generati inline dall'harness, non persistiti come byte.
- CAPE live: VM singola, guest Windows 11 Enterprise Evaluation con
  protezioni disabilitate per il lab, snapshot `cape_clean`, un solo run per
  campione; nel mattino `info.machine.status=failed` in 2/3 per hard timeout
  CAPE di 320 s; nella nuova run `stopping` in 3/3 e 0 retry. Nessun record
  DNS/TCP/UDP in tutte le 6 analisi (anche con `nslookup`/`ping`/`curl`
  eseguiti), nessun agente Aegis nel guest, nessuna prova di evasione/soak/
  concorrenza.
- Il primo submit del mattino (task #6) è fallito per VM spenta dopo lo
  spegnimento idle di WSL2 ed è escluso; i task validi del mattino sono #7–#9,
  quelli della nuova run #10–#12.
- Assessment e ibrido sono euristiche dichiarate (`v1.0`, non un antivirus né
  una garanzia di sicurezza): le signature comportamentali dual-use di CAPEv2
  restano falsi positivi (2 fixture `benign` su 3 nella nuova run); la
  confidenza misura la forza dell'evidenza disponibile, non la probabilità di
  malware; il verdetto ibrido non sostituisce la revisione dell'operatore.
- La normalizzazione post-run (`post-run-renormalization.json`) è stata
  rieseguita sui report grezzi salvati con il codice finale: `adapter-result.json`
  catturati live restano immutati; `cape-live-results.json` conserva i valori
  catturati. Il report del batch del mattino è conservato compresso
  (`cape-report.json.gz`) per dimensione; il contenuto è integrale.
- La nuova run live-only non ha riga statica nel corpus dei 28: l'ibrido ha
  `static=null` e confidenza `medium`; per un confronto completo serve una
  prossima run che includa anche i 3 nuovi fixture nel corpus statico.
- I campi nuovi (`processes` con `command_line`, `api_calls`, `commands`,
  `dropped_files`, `ttps` annidati, `dns` gerarchico) dipendono da ciò che
  CAPEv2 espone nel report: se il guest non produce traffico o il report non
  contiene `processtree`, il campo resta vuoto e viene dichiarato nei limiti.
- Lo statico non esegue, compila, renderizza o decomprime entry 7z/RAR; il
  deep triage dei membri archivio e' bounded a 8 membri ≤ 256 KiB; nessun
  archivio 7z reale e' stato testato (solo header sintetico).
- I tempi sono misure singole su host Windows 11 + WSL2, non statistiche
  ripetute; il max statico (177.776 ms) e' il primo parsing PDF con import
  `pypdf`.

## 5. Riproduzione

```bash
# Statico (+ live CAPE opzionale)
cd services/kraken
python scripts/k5_file_benchmark.py \
  --out-dir ../../docs/benchmarks/5.0/raw/file-analysis-2026-12-31

DETONATION_ENABLED=true DETONATION_PROVIDER=cape \
CAPE_URL=http://127.0.0.1:8100 CAPE_MACHINE=cuckoo1 \
CAPE_POLL_INTERVAL_S=3 DETONATION_TIMEOUT_S=420 \
python scripts/k5_file_benchmark.py \
  --out-dir ../../docs/benchmarks/5.0/raw/file-analysis-2026-12-31 \
  --cape-live --cape-timeout 420 --cape-poll-interval 3

# Nuova run live-only 2026-12-31 (fixture benign_batch_run/network_probe_batch/persistence_batch)
DETONATION_ENABLED=true DETONATION_PROVIDER=cape \
CAPE_URL=http://127.0.0.1:8100 CAPE_MACHINE=cuckoo1 \
CAPE_POLL_INTERVAL_S=3 DETONATION_TIMEOUT_S=420 \
python scripts/k5_file_benchmark.py \
  --out-dir ../../docs/benchmarks/5.0/raw/file-analysis-dynamic-2026-12-31 \
  --cape-live --cape-timeout 420 --cape-poll-interval 3

# Rivalutazione della normalizzazione sui report grezzi salvati (codice finale)
python scripts/k5_renormalize_cape_evidence.py \
  --dir ../../docs/benchmarks/5.0/raw/file-analysis-2026-12-31
python scripts/k5_renormalize_cape_evidence.py \
  --dir ../../docs/benchmarks/5.0/raw/file-analysis-dynamic-2026-12-31
```

File raw per campione CAPE: `cape-live/<id>/adapter-result.json` (live, non
modificato), `cape-report.json` o `cape-report.json.gz`,
`cape-status.json`, `renormalized-result.json`. Aggregati:
`post-run-renormalization.json`, `benchmark-results.json`,
`static-results.json`, `cape-live-results.json`, `manifest.json`,
`cape-live-run.log` (mattino) / `cape-live-run.txt` (nuova run; i `.log` sono
ignorati da `.gitignore`).
