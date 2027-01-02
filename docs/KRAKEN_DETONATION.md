# Kraken — detonazione file: strategia CAPEv2 → provider nativo

Data: 2026-12-19 (ricerca e adattatore). Aggiornato: 2026-12-30 (runtime
QEMU/KVM reale, golden image, gate Linux/KVM PASS, default `native`; nuova
prova live CAPE con guest Windows 11 Evaluation e adapter Kraken).

> **Verifica live CAPE 2026-12-30** (provider `cape` opt-in, guest Windows 11
> Enterprise Evaluation 25H2 gratuito gia' presente nel lab, nessun pagamento):
> task #5 `reported`, adapter `completed`, `provenance=detonation:cape:5`,
> `verdict=suspicious`, `score=46` (`malscore` 4.6), 3 processi
> (`cmd.exe` 8832 -> `cmd.exe` 6740 -> `HOSTNAME.EXE` 2840), 7 signature,
> report SHA-bound. La VM ha poi colpito l'hard timeout CAPE di 320 s (agente
> non responsivo) con `info.machine.status=failed`: il report esiste ed e'
> stato normalizzato, ma resta un lab a VM singola e non una prova di detection
> rate. Primo tentativo (task #4) fallito per spegnimento WSL2. Evidenza:
> `docs/benchmarks/5.0/raw/cape-live-2026-12-30/README.md`. Il guest Windows
> nativo QEMU/KVM resta **BLOCKED**; il guest Linux nativo resta coperto dai
> gate Linux/KVM del 2026-12-30.

> **Aggiornamento 2026-12-31 (assessment dinamico/ibrido).** Aggiunti
> `kraken-dynamic-assessment-v1` e `kraken-hybrid-assessment-v1` (verdetto
> rivisto fail-closed, `raw_verdict`/`adjusted`, confidence 0–100 con motivi,
> separazione signature comportamentali/artifact-only, fusione statico+dinamico,
> spiegazioni e limiti), normalizzazione CAPE arricchita (process tree/comandi/
> API/dropped/MITRE/DNS), 3 nuovi campioni live in
> `docs/benchmarks/5.0/raw/file-analysis-dynamic-2026-12-31/` e confronto
> interpretato in `docs/benchmarks/5.0/kraken-file-analysis.md` §2.1 e
> §3.1–3.4. Dettagli nella sezione "Assessment dinamico e verdetto ibrido".

> **Nota di migrazione.** CAPEv2 è legacy transitorio e opt-in. Nel target
> finale CAPE non è una dipendenza richiesta per installare o usare File
> Analysis: Kraken possiede orchestrazione, policy, staging, raccolta evidenze,
> report e cleanup tramite un provider nativo su runtime QEMU/KVM
> (`app/services/qemu_vm_runtime.py`, gate Linux/KVM PASS il 2026-12-30). Le
> sezioni storiche su CAPEv2 più sotto restano solo come riferimento di
> compatibilità fino alla rimozione, subordinata ai criteri residui.

## Strategia di migrazione CAPE → provider nativo Kraken (2026-12-29)

### Target di prodotto

Kraken gestisce nativamente l'intero ciclo dell'analisi dinamica: preflight,
submit/start, staging del campione, timeout/cancel, polling, raccolta e
normalizzazione delle evidenze, merge nel report, cleanup verificato e audit
per `analysis_job_id` e SHA-256. Non serve un servizio CAPE/CAPEv2 o esterno di
detonation. Il boundary di esecuzione resta un guest VM usa-e-getta con
snapshot pulito, reset e egress negato per default; l'hypervisor compatibile
(Linux/KVM) è un prerequisito locale dell'host e il runtime VM è implementato in
`app/services/qemu_vm_runtime.py` (gate Linux/KVM PASS il 2026-12-30). Kraken
non esegue né compila il campione nel processo web, nel
container ordinario o sull'host. Aegis nel guest è un sensore opzionale per
correlazione temporanea, mai un boundary di sicurezza.

## Aggiornamento 2026-12-31 — normalizzazione arricchita, retry e benchmark (worktree `5.0/par-kraken-analysis`)

- `normalize_cape_report` (`app/services/detonation.py`) produce anche:
  `detonation_type=capev2`, `signature_names`/`signature_count`, `malscore`
  normalizzato 0–10, `score_available`, `score_scale`, `score_methodology`
  (sorgente `capev2_malscore`, conversione ×10, soglie 7.0/3.0/0),
  `verdict_reason` (malscore → score → verdetto, conteggi evidenze, stato
  macchina), `explanation`, `limits`, `evidence_counts`, `machine_status`,
  `machine_name`, `duration_s`, `not_safety_verdict=true`. `process_tree`
  include `command_line` da `behavior.processtree` quando presente; `behavior`
  include `weight`/`alert` delle signature. Se `malscore` manca, il motivo dice
  esplicitamente che `score=0`/`verdict=unknown` sono placeholder e non un
  verdetto di sicurezza; se `info.machine.status` non è `completed`/`success`,
  lo stato viene registrato in `verdict_reason`, `explanation` e nei limiti.
- `cape_adapter.py` versione `1.1`: retry sui poll di stato con errori di
  trasporto o HTTP 5xx (massimo 3 tentativi, pausa 0,05 s, eventi lifecycle
  `status/retry`), poi errore esplicito; i nuovi campi normalizzati sono
  propagati nel risultato adapter e in `report_summary`.
- `file_analysis.py`: `_merge_detonation` include i nuovi campi nella
  whitelist; `aegis_summary.risk` include `band`, `raw_score`, `capped`,
  `explanation`; il report top-level include `risk_band`.
- Test: `test_detonation_cape.py` 6 passed, `test_cape_adapter.py` 26 passed
  (incluso retry di due HTTP 503 transitori); suite mirata dinamica verde.
- Benchmark live 2026-12-31 (stessi criteri per Kraken e baseline CAPEv2,
  guest Windows 11 Evaluation, 3 campioni): dettaglio, numeri e differenze in
  `docs/benchmarks/5.0/kraken-file-analysis.md`; raw in
  `docs/benchmarks/5.0/raw/file-analysis-2026-12-31/`.

### Stato attuale (2026-12-30)

- **Runtime QEMU/KVM reale:** `QemuKvmRuntime` in
  `app/services/qemu_vm_runtime.py` (solo standard library) implementa
  `ManagedVMRuntime`: overlay qcow2 per sessione da golden image read-only,
  campione e config in dischi raw read-only, `-nic none`, serial evidence,
  cleanup verificato. Dettagli e tecnica in `docs/KRAKEN_VM_RUNTIME.md`.
- **Gate reale Linux/KVM: PASS.** WSL2 Ubuntu 24.04 con `/dev/kvm`, QEMU 8.2.2,
  golden image Linux pre-provisionata e guest disposable: 7,74 s,
  `sample_executed=true`, `guest_network_devices=["lo"]`, 4 probe egress
  bloccati, `process_tree` osservato, `executed_in_web_process=false`,
  `verdict=unknown`, cleanup verificato, golden image invariata, nessun residuo.
  Evidenza: `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json`.
  Fail-closed pre-attestazione verificato in gate; il manifest viene attestato
  `egress_verified=true` solo dopo il successo.
- **Default `native`:** config, `.env.example`, Compose root/server, packaging
  Kraken, `aegisctl.sh/ps1` e `configure-server.ps1` usano
  `DETONATION_PROVIDER=native`. `http` e `cape` restano opt-in; CAPE non è
  rimosso.
- **Stati espliciti:** `not_available`, `blocked`, `queued`, `running`,
  `completed`, `partial`, `error` (alias runtime normalizzati; nessun verdetto
  `clean`/`safe`; `clean`/`safe`/`benign` diventano `unknown` con motivo).
- **UI:** `analysis.js`/`analysis.html` mostrano stati nativi, provider,
  preflight, isolamento, cleanup verificato/residui, artifacts array, lifecycle
  e `executed_in_web_process=false`; nessun badge verde per `clean`/`benign`
  legacy o per stati non completati.
- **Limiti ancora aperti:** guest Windows **BLOCKED** (manca golden image +
  agente Windows), `high_interaction` **BLOCKED** (non implementato), escape/
  stress/soak e contatori firewall/host **NOT PROVEN**; boundary/reset/TTL/
  concorrenza **PASS** (35/35 su WSL2); l'immagine `aegis-kraken` include
  `qemu-system-x86`/`qemu-utils` e il gate provider in container è **PASS**
  (7,8 s); il Compose di default non monta `/dev/kvm` né golden image (preflight
  fail-closed), l'overlay dedicato è documentato in `KRAKEN_VM_RUNTIME.md` §6;
  host dedicato/worker di produzione, browser/E2E, screen reader e review
  indipendente **NOT TESTED**. Il runtime nativo non è dichiarato GA.
- **Verifica read-only del preflight (host Windows):**

```bash
cd services/kraken
python -c "import json; from app.services.vm_preflight import run_vm_preflight; print(json.dumps(run_vm_preflight(), indent=2))"
```

Copertura locale: `tests/unit/test_qemu_vm_runtime.py` (10 test),
`tests/unit/test_native_detonation.py` (20 test: bridge/preflight fail-closed,
protocolli, ciclo completo con artifact e lifecycle, staging/egress bloccato,
timeout/cancel, poll/preflight errori, SHA mismatch/missing, cleanup non
verificato -> `partial`, normalizzazione limiti/verdict incluso rifiuto
isolamento non valido, worker unavailable/completed, capabilities/upload senza
CAPE, outbox `kraken-dynamic`, validate_secrets senza URL esterni),
`test_vm_preflight_k3b.py` (6), `test_analysis_engines.py` (11),
`test_ui_k5.py`; legacy `test_cape_adapter.py` (25) e `test_detonation_cape.py`
(5) restano verdi per compatibilità. Il worker non trasforma mai provider
assente/errore/timeout in verdict dinamico: `detonation.status` resta esplicito
e `limitations` dichiara `static-only` quando manca evidenza dinamica.

### Interfaccia con il runtime e preflight

Vedi il contratto completo in `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md` e la
tecnica in `docs/KRAKEN_VM_RUNTIME.md`. In sintesi: `QemuKvmRuntime` implementa
`ManagedVMRuntime` (`preflight`, `create_session`, `stage_sample`, `start`,
`poll`, `collect_evidence`, `cancel`, `cleanup`); `get_default_runtime()`
restituisce il runtime QEMU/KVM; `vm_preflight.run_vm_preflight()` è un adapter
read-only fail-closed usato da `analysis-capabilities` e `detonation_configured()`.
Kraken fornisce job id, SHA-256, timeout e staging, e pretende cleanup verificato
e audit. La UI è stata aggiornata (handoff §3); browser/E2E e screen reader
restano non verificati.

### Fasi

1. **Fase 0 — Inventario e contratto (fatto):** classificazione di tutte le
   occorrenze CAPE/HTTP/provider assente, contratto provider/runtime, test
   fake/in-process e isolamento dell'adapter CAPE dal worker/report.
2. **Fase 1 — Provider nativo (fatto):** implementazione, integrazione
   worker/config/capabilities/outbox, test contratto. Nessun fallback
   silenzioso a `clean`/static; job row `.completed` con report `static-only` è
   uno stato del job, non un verdetto dinamico.
3. **Fase 2 — Gate VM reale (PASS Linux/KVM; parziale):** runtime QEMU/KVM,
   golden image Linux, overlay/campione/config read-only, `-nic none`, probe
   egress bloccati, cleanup verificato; evidenza 2026-12-30. Restano aperti
   guest Windows, `high_interaction`, escape/stress/concorrenza reali, contatori
   firewall/host e runtime dentro immagine Compose.
4. **Fase 3 — Switch default (fatto per Linux `dynamic_analysis`):**
   `DETONATION_PROVIDER=native` default in config/Compose/packaging/CLI;
   capabilities/upload usano il provider nativo con preflight fail-closed;
   `http`/`cape` restano opt-in. Browser/E2E e screen reader non verificati.
5. **Fase 4 — Rimozione legacy (non eseguita):** rimuovere adapter/client
   CAPE, config `CAPE_*`, branch worker CAPE, test legacy, bundle/packaging
   `aegis-cape`, script/workflow/CLI/Compose/docs obsoleti e valutare la
   rimozione del provider HTTP esterno; mantenere lettura storica dei report
   con `detonation:cape:*` senza codice CAPE. Subordinata ai criteri residui e
   alla decisione sugli owner packaging/CI/Brain/docs.
6. **Fase 5 — GA (non raggiunta):** dichiarazione solo con evidenza reale
   registrata in `STATUS.md` e claim matrix aggiornata.

### Inventario CAPE classificato (worktree della corsia)

| Area / percorso | Uso CAPE | Classificazione | Azione di migrazione |
| --- | --- | --- | --- |
| `services/kraken/app/services/detonation.py` | client CAPE + normalizzazione report + HTTP legacy | opzionale/transitorio | rimuovere parte CAPE dopo fase 2/3; tenere lettura report storici generica |
| `services/kraken/app/services/cape_adapter.py` (estratto da `file_analysis.py`) | adapter lifecycle CAPE (`run_cape_v2_adapter`) | opzionale/transitorio | disattivato se `provider!=cape`; eliminare dopo switch nativo |
| `services/kraken/app/services/file_analysis.py` | dispatch worker `cape` + merge/report generico | branch CAPE transitorio | rimuovere branch e import alias dopo fase 3; orchestrazione/report restano provider-neutral |
| `services/kraken/app/services/native_detonation.py` | nessuna dipendenza CAPE; provider/runtime nativo | target | mantenere; collegato a `QemuKvmRuntime` reale |
| `services/kraken/app/core/config.py` | `CAPE_URL`, `CAPE_API_TOKEN`, `CAPE_MACHINE`, `CAPE_POLL_INTERVAL_S`, provider `cape` | opzionale/condizionale (`provider=cape` + enabled) | rimuovere campi/validazione CAPE dopo fase 3; `DETONATION_PROVIDER=native` default |
| `services/kraken/app/api/v1/endpoints/ops.py` | reason/label/upload per provider legacy e nativo | contratto stabile; wording CAPE transitorio | mantenere chiavi; rimuovere wording CAPE dopo switch |
| `services/kraken/app/services/aegis_ingest.py` | sensor `capev2` per provenance CAPE; `kraken-dynamic` per native | compatibilità storica | mantenere mapping storico; nessuna dipendenza runtime CAPE |
| `services/kraken/tests/unit/test_cape_adapter.py`, `test_detonation_cape.py`, `test_detonation_http_live.py` | test legacy CAPE/HTTP | opzionale/transitorio | non richiesti dai test nativi; rimuovere/archiviare a rimozione adapter |
| `services/kraken/tests/unit/test_native_detonation.py` | test contratto nativo | target | mantenere ed estendere al gate reale |
| `services/kraken/.env.example`, `services/kraken/docker-compose.yml`, `docker-compose.yml` (root), `packaging/server/kraken/**` | variabili CAPE e pass-through, default `native` | default migrato in questa corsia; CAPE ancora opzionale | pass-through `KRAKEN_NATIVE_VM_*` aggiunto; rimuovere env CAPE/bundle legacy dopo i criteri residui |
| `packaging/cape/**`, `scripts/build-cape-bundle.sh`, `.github/workflows/**`, `packaging/windows/server/*`, `scripts/tests/test_cape_bundle.py`, `scripts/tests/aegisctl_smoke.sh` | bundle/CLI/CI CAPE | bundle/CI ancora legacy; CLI default native | `aegisctl.sh/ps1`, `configure-server.ps1`, `attach-kraken.sh` e smoke test aggiornati a `native`; rimuovere bundle/CI legacy dopo i criteri residui |
| `aegis-brain/app/rules/sigma/rules/deception_capev2_detonation.yml` | regola Sigma CAPEv2 | storica/compatibilità (owner Brain/Terra) | mantenere o migrare con owner; non è dipendenza Kraken |
| `docs/ARCHITECTURE.md`, `docs/AEGISCTL_CLI.md`, `docs/DOCS_MAP.md`, `CHANGELOG.md`, `docs/benchmarks/5.0/raw/cape-live-2026-12-20/` | documentazione/evidenza storica | storica/documentale | aggiornare owner docs; evidenza 2026-12-20 immutabile come lab history |

**Nessuna occorrenza CAPE è obbligatoria per installare o usare File Analysis**
(statica o nativa); l'unica obbligatorietà condizionale è `CAPE_URL` (e token,
se previsto) quando l'operatore sceglie esplicitamente `provider=cape` con
detonation abilitata. `requirements` Kraken non richiede SDK CAPE.

**Percorsi di stato/fallback controllati:** `detonation_configured()` non
abilita mai il provider nativo senza preflight verificato; il bridge
restituisce `not_available`/`blocked` con motivo; l'orchestrazione non produce
verdict/score per stati non `completed`; cleanup non verificato degrada a
`partial`; il worker conserva il triage statico con `limitations` esplicite e
non emette `verdict: clean/safe`. I client esterni legacy possono ancora
accettare verdict arbitrari dal worker HTTP (`normalize_report`) o mappare
`malscore=0` a `benign` (`normalize_cape_report`) — comportamento legacy
documentato, confinato ai provider opt-in: non è mai usato dal percorso nativo
e va rimosso con gli adapter in fase 4. Il provider HTTP legacy resta opt-in e
sarà rivalutato in fase 4.

### Rischi e mitigazioni

- **Host senza KVM / runtime non implementato:** stato `not_available` o
  `blocked`, nessuna esecuzione; nessuna dichiarazione disponibilità/GA.
- **Esecuzione di sample reali:** vietata su host/container; solo guest
  disposable approvato con campione benigno autorizzato; nessun test distruttivo
  su questo host condiviso.
- **Evasione/egress/dirty snapshot:** egress deny-by-default verificato,
  snapshot pulito, reset per job, quote e cleanup verificato obbligatori;
  cleanup non verificato -> `partial` senza verdict/score.
- **Sovrastima delle evidenze:** assenza di attività non è prova di sicurezza;
  `limitations` esplicite; fatti statici separati da `observations` dinamiche;
  verdict nativi solo `malicious`/`suspicious`/`unknown`.
- **Compatibilità CAPE/HTTP:** default `native`; `http` e `cape` restano opt-in,
  adapter isolato, test legacy verdi; rimozione CAPE solo dopo i criteri residui
  e la migrazione coordinata di packaging/bundle/CI/owner per non rompere
  installazioni esistenti.
- **Licenza/media guest:** forniti dall'operatore, mai redistribuiti; prerequisito
  documentato e verificato dal preflight Deception.

### Prerequisiti host e licenza guest

Host Linux con `/dev/kvm` utilizzabile, RAM/disco sufficienti (minimi preflight
2 GiB/5 GiB; raccomandati 8 GiB/20 GiB), hypervisor e firewall hardened,
rete isolata senza host/LAN/Internet/DNS, niente clipboard/cartelle condivise/
USB/socket, snapshot pulito approvato e reset verificato, quote CPU/RAM/storage/
PID/concorrenza/TTL, media guest e licenza forniti dall'operatore (nessuna
redistribuzione), audit per `analysis_job_id` e SHA-256, cleanup verificabile.
Aegis nel guest è opzionale e non è un boundary di sicurezza.

### Criteri per rimuovere l'integrazione CAPE

Tutti i criteri elencati in `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md` §5.
Stato al 2026-12-30: criteri 1 e 3 soddisfatti per `dynamic_analysis` Linux
(runtime reale, preflight `runtime_implemented=true`/`available=true`, egress
verificato, default `native` senza URL esterni); criterio 2 **parziale** (gate
reale con probe e cleanup, ma escape/stress/concorrenza e contatori
firewall/host non eseguiti); criteri 4–6 **non eseguiti** (CAPE resta opt-in,
packaging/CI/bundle legacy presenti, test legacy verdi, browser/E2E no).
Quindi **CAPE non va rimosso adesso**: resta transitorio e la migrazione non è
completa.

## Stato corrente del gate VM — 2026-12-30 (worktree `5.0/par-kraken-analysis`)

**Gate runtime nativo QEMU/KVM: PASS su guest Linux disposable in WSL2/KVM.**
Host: WSL2 Linux 6.6.87.2, QEMU 8.2.2, `/dev/kvm`; golden image
`kraken-ubuntu-24.04-golden.qcow2` (SHA-256
`8beafd91bdfb42485e53681387ee71c48afeb508e26a7e368a6e12d2522735fd`), campione
benigno autorizzato `benign_probe.sh` (SHA-256
d270e8fcf990c5fbb03b4f93e4a128a143109b226fd624ba041298ecdebd7bf9). Esito:
`result=pass`, 7,74 s, sessione `native-daeba32dedde4369`, `sample_executed=true`,
`guest_network_devices=["lo"]`, 4 probe bloccati (`errno=101`),
`process_tree` con 3 processi, `executed_in_web_process=false`, `verdict=unknown`,
`cleanup.status=verified`, `residuals=[]`, golden image SHA invariata, sessione
rimossa, nessun processo residuo, preflight finale `available=true`. Evidenza:
`docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json`.

Su Windows (host di sviluppo) il preflight read-only resta
`available=false`, `runtime_implemented=false`, motivo
`"no provisioned KVM/VM host (Windows host is not a supported VM runtime)"`:
nessun test distruttivo o campione reale è stato eseguito su Windows. Su Linux
senza golden image/manifest attestato il preflight resta `blocked`/
`not_available` e `create_session` viene rifiutata. Il guest Windows e
`high_interaction` restano bloccati; il gate provider in container
`aegis-kraken:local` con QEMU e `/dev/kvm` è **PASS** (7,8 s), mentre il
Compose di default resta fail-closed senza mount KVM/golden e l'esecuzione su
host dedicato/worker di produzione non è testata (vedi `KRAKEN_VM_RUNTIME.md`
§6).

Copertura locale legacy (mock/server HTTP locale, nessuna esecuzione del
campione): `tests/unit/test_cape_adapter.py` (25 test) e
`tests/unit/test_detonation_cape.py` (5 test) restano verdi; il worker registra
`detonation.status=error`, `provenance` static-only e `limitations` esplicite,
nessun verdetto `clean`/`safe`.

## Evidenza storica 2026-12-20 (non rieseguita il 2026-12-29)

Il 2026-12-20 fu verificato live un CAPEv2 locale con guest Windows 11 e
snapshot `cape_clean` (task batch: 4 processi, 7 segnali,
`provenance=detonation:cape:3`). Evidenza:
`docs/benchmarks/5.0/raw/cape-live-2026-12-20/`. Resta un lab a VM singola,
con campioni benefici; non e' una prova di produzione o di famiglie malware
ne' lo stato verificato corrente.

## Risposta breve

Non c'è un servizio esterno pubblico che sia allo stesso tempo gratuito,
adatto a campioni aziendali confidenziali e compatibile con il contratto
`DETONATION_URL` senza sorprese. La strada gratuita e privata ora è il
**provider nativo Kraken su QEMU/KVM** (default, gate Linux/KVM PASS il
2026-12-30; richiede host Linux con `/dev/kvm` e golden image). La alternativa
storica **CAPEv2 self-hosted** resta opt-in: software open source gratuito ma
con host KVM e guest Windows 10/11 fornito dall'operatore, quindi non a costo
zero di infrastruttura.

Kraken ora ha tre provider (default nativo):

| `DETONATION_PROVIDER` | Cosa fa | Quando usarlo |
|---|---|---|
| `native` (default) | Provider nativo QEMU/KVM: golden image/gate verificati sul host Linux/KVM; campione in guest disposable, nessun device di rete, evidenza serial bounded, cleanup verificato. Richiede host Linux/KVM, golden image/manifest e QEMU nel contesto del worker. | Installazioni con host Linux/KVM predisposto; altrimenti preflight fail-closed e triage statico disponibile. |
| `http` (opt-in) | `POST` multipart a `DETONATION_URL` con `file` + `sha256`; importa il JSON restituito (process_tree, dns_history, iocs, mitre, behavior, verdict, score). | Provider esterno con un proprio traduttore. |
| `cape` (opt-in) | Client nativo CAPEv2: invia il file, esegue polling dello stato, scarica il report JSON e lo normalizza nello stesso formato. | Laboratorio CAPEv2 self-hosted sulla rete dell'operatore. |

## Provider esterni valutati (2026-12-19)

- **Hybrid Analysis (CrowdStrike Falcon Sandbox)** — API v2 con chiave
  gratuita per la community, ma il piano gratuito è "restricted" e i campioni
  caricati sul servizio pubblico possono finire nella ricerca/YARA della
  community. Non adatto a file di cliente; il formato di risposta e il flusso
  asincrono non coincidono con `DETONATION_URL`. Non integrato.
  Riferimenti: <https://hybrid-analysis.com/docs/api/v2>,
  <https://hybrid-analysis.com/faq>.
- **CAPE Sandbox pubblico** (`capesandbox.com`) — istanza dimostrativa con
  limiti e condivisione pubblica; utile solo per file innocui di prova, mai
  per campioni reali. Non consigliata.
- **ANY.RUN** — il piano gratuito non include l'API REST; l'API parte dai
  piani a pagamento. Non integrato.
- **Threat.Zone** — API con token; offerta SaaS/on-prem, non un servizio
  gratuito senza vincoli. Non integrato.
- **CAPEv2 self-hosted** — open source, gratuito, i campioni restano nella
  rete dell'operatore. Richiede host dedicato con KVM e VM Windows
  (Ubuntu 24.04 consigliato, VM Windows 10/11 23H2). È l'opzione scelta.
  Riferimenti: <https://github.com/kevoreilly/CAPEv2>,
  <https://capev2.readthedocs.io/en/latest/usage/api.html>.

## Bundle separato CAPEv2 (5.0)

L'integrazione e' distribuita anche come **bundle separato e opzionale**
`aegis-cape-<versione>.tar.gz` (+ `.sha256`), costruito con:

```bash
VERSION=5.0.0 ./scripts/build-cape-bundle.sh
```

Il bundle contiene `install.sh`, `attach-kraken.sh`, `preflight.sh`,
`cape.env.example`, questo documento e il README. **Non** contiene la ISO
Windows, l'immagine VM o l'installer CAPEv2/KVM: l'host KVM/CAPEv2 resta
dedicato e preparato dall'operatore secondo la sezione successiva. Non entra
nei pacchetti `.deb`/MSI Aegis, Kraken o `aegis-suite` e non nel bundle
`aegis-suite-<versione>.tar.gz`; si scarica come artefatto a parte della release.

Sul server che esegue gia' Kraken o Aegis Suite:

```bash
tar -xzf aegis-cape-5.0.0.tar.gz
cd aegis-cape-5.0.0
sudo CAPE_URL=http://192.168.122.1:8000 CAPE_API_TOKEN='<token>' \
    CAPE_MACHINE=win11 ./install.sh
```

`install.sh` esegue prima `preflight.sh` (raggiungibilita' dell'API CAPEv2 dal
server Kraken) e poi `attach-kraken.sh`: scrive in modo idempotente le chiavi
`KRAKEN_DETONATION_ENABLED=true`, `KRAKEN_DETONATION_PROVIDER=cape`,
`KRAKEN_CAPE_URL`, `KRAKEN_CAPE_API_TOKEN`, `KRAKEN_CAPE_MACHINE`,
`KRAKEN_CAPE_POLL_INTERVAL_S` in `/etc/aegis/kraken.env`, preservando le altre
righe, e riavvia Kraken con `aegisctl restart kraken`. Opzioni: `--no-restart`,
`--no-preflight`, `--disable`. Dettagli in `packaging/cape/README.md`.
I compose Aegis e Kraken inoltrano ora al container anche `DETONATION_PROVIDER`,
`CAPE_URL`, `CAPE_API_TOKEN`, `CAPE_MACHINE` e `CAPE_POLL_INTERVAL_S`; senza
questo passaggio il provider `cape` non era raggiungibile dal container.

## Configurazione da CLI (`aegisctl`)

Sia su Linux sia su Windows (PowerShell elevato) l'aggancio a CAPEv2 o a un
detonatore HTTP si può fare senza modificare a mano `/etc/aegis/kraken.env` o
`C:\ProgramData\Aegis\*.env`:

```bash
sudo aegisctl configure kraken \
  --cape-url https://cape.lab.example \
  --cape-token-file /root/cape.token \
  --cape-machine win11 \
  --cape-poll-interval 5 \
  --detonation-timeout 180
sudo aegisctl restart kraken
```

- `--cape-token-file FILE` legge una sola riga non vuota da un file leggibile da
  root/Administrator. Il token non viene mai stampato: `configure` riporta solo
  `(token set)` / `(token empty)`; `aegisctl credentials` non stampa i token di
  detonazione.
- Se si cambia `--cape-url` (o `--detonation-url`) senza passare un nuovo file
  token, il vecchio token viene cancellato per non inviarlo a un endpoint
  diverso. Per ruotare il token si può usare `--cape-token-file` con lo stesso
  URL.
- `--native` seleziona il provider nativo QEMU/KVM; `--disable-cape` (alias
  `--disable-detonation`) disabilita la detonazione e riporta il provider a
  `native`; i valori salvati restano nel file env.
- `--detonation-url URL --detonation-token-file FILE` configura il detonatore
  HTTP generico. `aegisctl configure kraken` senza opzioni stampa lo stato
  corrente (URL, provider, macchina CAPE, timeout) senza stampare token.
- Gli altri campi Kraken modificabili da CLI sono `--port`,
  `--public-base-path` e `--ingest-url`. I valori non correlati e gli altri
  segreti vengono preservati; il file resta `0600` (Linux) o con ACL privata
  (Windows).

Il bundle `aegis-cape` con `install.sh`/`attach-kraken.sh` resta la strada più
comoda per agganciare un host CAPEv2 già pronto da un server Linux; su Windows
si usa `aegisctl configure kraken` (Docker Desktop e API CAPEv2 raggiungibile
dalla rete del server). Nessuno dei due metodi installa CAPEv2 o una VM.

## Configurazione CAPEv2

Nel `.env` di Kraken (vedi `services/kraken/.env.example`):

```dotenv
DETONATION_ENABLED=true
DETONATION_PROVIDER=cape
CAPE_URL=http://cape.internal:8000
CAPE_API_TOKEN=...          # token DRF, opzionale se l'auth API è disattivata
CAPE_MACHINE=win10          # opzionale: nome VM in CAPEv2
CAPE_POLL_INTERVAL_S=5
DETONATION_TIMEOUT_S=120    # include invio, analisi e download report
```

Con `DETONATION_ENABLED=true` la pagina File Analysis abilita la casella del
motore dinamico (etichetta `CAPEv2 dynamic` con provider `cape`) e la
selezione è per singolo job. Con `DETONATION_ENABLED=false` la casella resta
disabilitata e il report indica `detonation: disabled` o `not_requested`.

Su CAPEv2 devono essere abilitati in `api.conf` gli endpoint usati:

- `POST /apiv2/tasks/create/file/` (file create)
- `GET /apiv2/tasks/status/<id>/` (task status)
- `GET /apiv2/tasks/get/report/<id>/json/` (task report; l'utente API deve
  poter scaricare i report, ad esempio `ALLOW_DL_REPORTS_TO_ALL` o permesso
  `reports` sul profilo)
- autenticazione token se attiva: header `Authorization: Token <CAPE_API_TOKEN>`

Attenzione: il throttle di default di CAPEv2 è circa 5 richieste/minuto; con
polling a 5 s un'analisi lunga può consumare il budget. Aumentare il limite
nel profilo utente/`api.conf` o alzare `CAPE_POLL_INTERVAL_S`.

### Host KVM separato e isolamento

CAPEv2 esegue malware: va installato su un host KVM dedicato, separato
fisicamente o virtualmente dall'host Aegis/Kraken e dalla rete di produzione.
Requisiti minimi prima di collegarlo:

- API CAPEv2 (`CAPE_URL`, di norma porta 8000) raggiungibile solo dalla rete
  interna di Kraken o dalla VPN di gestione; niente port forwarding pubblico.
  Il firewall dell'host CAPEv2 accetta solo l'indirizzo sorgente del server
  Kraken (o della rete Docker dedicata) sulla porta API.
- Rete della VM Windows di analisi isolata (host-only o bridge senza NAT,
  senza route verso Internet e verso la LAN aziendale). Se serve rete simulata,
  usare un servizio INetSim falso isolato, non l'uscita reale.
- Nessuna cartella condivisa, clipboard, drag-and-drop o USB tra host e guest;
  snapshot pulito ripristinato prima di ogni campione; disco della VM su storage
  separato e monitorato.
- Host KVM aggiornato (QEMU/libvirt/CAPEv2), accesso amministrativo ristretto,
  token API in file root-only (`0600`), `CAPE_API_TOKEN` mai in argomenti di
  comando o log. Preferire HTTPS interno o tunnel, non HTTP in chiaro su rete
  condivisa.
- Non condividere volumi, socket Docker o credenziali tra l'host CAPEv2 e lo
  stack Aegis/Kraken. Il bundle `aegis-cape` configura solo il collegamento, non
  installa né isola l'host per l'operatore.

Se `CAPE_URL` punta a `127.0.0.1` dell'host del server, il container Kraken non
lo raggiunge: usare l'indirizzo dell'host KVM sulla rete interna (o il gateway
Docker solo per un lab temporaneo).

### Come viene letto il report

CAPEv2 non pubblica un verdetto testuale, ma `malscore` (0–10). L'adattatore
lo converte in punteggio 0–100 (`malscore * 10`) e deriva il verdetto:

- `malscore >= 7.0` → `malicious`
- `malscore >= 3.0` → `suspicious`
- `0 < malscore < 3.0` → `unknown`
- `malscore == 0` → `benign`

Campi mappati: `behavior.processes` → `process_tree` (con `command_line` da
`behavior.processtree` se presente); `network.domains` → `dns_history` e IOC
domini; `network.hosts` → IOC IP; `network.http` → IOC URL; `signatures` +
`ttps` → `behavior` (con `weight`/`alert`) e `mitre`; SHA-256 verificato contro
quello del campione. In aggiunta: `signature_names`/`signature_count`,
`malscore`, `score_available`, `score_scale`, `score_methodology`,
`verdict_reason`, `explanation`, `limits`, `evidence_counts`, `machine_status`,
`machine_name`, `duration_s`, `not_safety_verdict`. Tutto viene troncato e
limitato (max 200 elementi, 4096 byte per voce) prima di essere unito al report
statico. La provenienza diventa `detonation:cape:<task_id>` e il report finale
`static+detonation:cape:<task_id>`.

### Assessment dinamico e verdetto ibrido (2026-12-31)

`app/services/dynamic_assessment.py` aggiunge due livelli sopra il report
normalizzato, senza modificare il verdetto grezzo del provider:

- **Assessment dinamico** (`kraken-dynamic-assessment-v1` `1.0`): separa le
  signature **comportamentali** da quelle **artifact-only** (prefissi
  `static_pe_`/`pe_`, `invalid_authenticode_signature`), applica regole
  fail-closed (macchina `failed`/nessuna esecuzione/score assente non diventano
  `benign`), produce `verdict`, `raw_verdict`, `adjusted` (es.
  `unknown->benign`, `benign->unknown`), `confidence` `high|medium|low`,
  `confidence_score` 0–100, `confidence_reasons`, `execution`, `signatures`
  (conteggi behavioral/artifact e categorie), `behavior`, `explanation` e
  `limits`. Resta dichiarato `not_safety_verdict=true`.
- **Assessment ibrido** (`kraken-hybrid-assessment-v1` `1.0`): fonde statico e
  assessment dinamico in `malicious | suspicious | unknown | benign`, con
  `confidence`, `confidence_score`, `signals`, `explanation`, `limits`;
  `static`/`dynamic` sono inclusi come provenienza. Se lo statico è critico e
  il dinamico è `unknown`, l'ibrido resta `suspicious` (il dinamico non
  assolve); se lo statico è pulito e il dinamico è `benign`, l'ibrido è
  `benign` con il limite esplicito che non è una garanzia di sicurezza.

`normalize_cape_report` espone inoltre `processes` fusi da `processtree` e
`behavior.processes`, `command_line`, `api_calls_count`/categorie/high-signal
API, `behavior_summary`, `commands`, `dropped_files`, `ttps` annidati
signature→MITRE e `dns` gerarchico (`domains`/`hosts`/`http`/`tcp`/`udp`).
Il report finale (allowlist di `file_analysis.py`) contiene `assessment`,
`confidence`, `confidence_score`, `raw_verdict`, `hybrid_assessment` e la copia
additiva in `aegis_summary`; la UI `analysis.js` mostra badge/riga ibrida,
confidenza, `raw_verdict` e dettagli con escaping HTML.

Esempio verificato sui 3 report del 2026-12-31 (post-renormalizzazione):
`os_whoami` raw `unknown` 27 → `benign` medium 55 (esecuzione osservata, solo
signature behavioral/low); `suspicious_pe` raw `benign` 0 → `unknown` low 0
(macchina failed, 0 processi, unica signature artifact-only) e ibrido
`suspicious` medium 55 con lo statico critico; `suspicious_batch` raw
`malicious` 100 confermato high 70. La nuova run live (3 campioni live-only)
conferma `persistence_batch` `malicious` high 90 e mostra il limite: 2 fixture
`benign` con utility Windows dual-use restano `suspicious` medium 69,
ereditando i falsi positivi delle signature CAPEv2. Dettagli e tabelle in
`docs/benchmarks/5.0/kraken-file-analysis.md` §2.1 e §3.2–3.3.

## CAPEv2 è professionale?

CAPEv2 è un sandbox malware open source usato in ricerca, laboratori CSIRT e
analisi forense; non è un giocattolo dimostrativo. L'integrazione di Aegis/Kraken
è però **lab-grade** e va descritta con onestà:

- il software CAPEv2 è maturo e diffuso, ma una distribuzione CAPEv2 in
  produzione richiede un host KVM dedicato, VM Windows aggiornate, snapshot
  puliti, isolamento di rete, hardening dell'API, gestione dei limiti di rate,
  backup e manutenzione: non è "installato e dimenticato";
- l'adattatore Kraken è stato testato con un server CAPEv2 locale vivo (Windows
  11, snapshot `cape_clean`) su un batch di test/benigno in una singola VM, oltre
  ai test automatici con server simulato; non è una prova su famiglie di malware
  reali né una certificazione di produzione;
- CAPEv2 non è incluso nei bundle Aegis/Kraken/suite e non è supportato da
  questo progetto come appliance chiavi in mano; l'operatore lo installa,
  aggiorna e isola separatamente;
- il verdetto dipende da `malscore` e dagli anti-evasion della VM; va tarato e
  verificato sul proprio lab. Non usare i risultati come unica prova di
  innocuità o di colpevolezza di un file.

La pagina **File Analysis** di Kraken unifica il flusso senza uscire dalla
console: l'operatore sceglie i motori e vede il report strutturato. Kraken
static è sempre incluso; **Aegis deep static** e **CAPEv2 dynamic** (o il
detonatore HTTP) sono opzionali e restano disabilitati con il motivo indicato
quando non configurati (`GET /api/v1/ops/analysis-capabilities`).

- **Aegis deep static** chiama Brain `POST /api/v1/total/upload` e
  `GET /api/v1/total/reports/{sha256}` con `X-Api-Key` = `KRAKEN_INGEST_KEY`
  (lo stesso segreto condiviso dell'ingest). Brain non esegue il campione:
  aggiunge parser, YARA, disasm e IOC profondi; il risultato viene normalizzato
  e limitato nel report Kraken con provenienza `static+aegis-static`. Un errore
  di Aegis viene registrato nel report senza annullare l'analisi statica Kraken.
- **CAPEv2 dynamic** viene eseguito solo se selezionato e configurato
  (`DETONATION_ENABLED=true` e provider `cape` o `http`); aggiunge process tree,
  DNS history, comportamento, MITRE e IOC con provenienza
  `static+aegis-static+detonation:...` (o `static+detonation:...`).
- Aegis Total non è più una pagina del console Aegis: l'API Brain
  `/api/v1/total` resta per il motore interno e per Kraken.

Configurazione lato Kraken (nel `.env` o con `aegisctl`):

```dotenv
AEGIS_TOTAL_URL=http://aegis-brain:8000/api/v1/total
AEGIS_TOTAL_KEY=<stesso KRAKEN_INGEST_KEY>
AEGIS_TOTAL_TIMEOUT_S=180
```

Se URL o chiave sono vuoti, la capability Aegis risulta non disponibile nella
pagina File Analysis. Non esiste ancora un comando/agente che selezioni una
directory o un processo locale e avvii automaticamente l'analisi: resta una
funzione di orchestrazione futura (vedi `docs/ARCHITECTURE.md`, sezione file
analysis).

## Sicurezza e limiti

- Il sandbox è codice che esegue malware: va isolato in una rete dedicata,
  senza route verso Internet o verso la rete di produzione; snapshot pulito
  della VM prima di ogni analisi.
- Non esporre `CAPE_URL` o l'API CAPE su Internet; usare rete interna e token.
- `DETONATION_TIMEOUT_S` è il tempo massimo complessivo; allo scadere il job
  di analisi file registra `failed` con il motivo e mantiene il report statico.
- Se `DETONATION_ENABLED=false` o il provider non è configurato, il report
  resta `static-only` e lo dichiara.
- Le chiamate a CAPEv2 sono testate localmente con server HTTP simulato
  (`services/kraken/tests/unit/test_detonation_cape.py`, 7 test) e adapter/worker
  (`services/kraken/tests/unit/test_cape_adapter.py`, 26 test, inclusi provider
  down su porta chiusa e worker senza fallback silenzioso), oltre ai test di
  `file_analysis` e ai 7 test di `test_dynamic_assessment.py`. Il 2026-12-31
  sono state eseguite 6 analisi live in totale (3 report del mattino
  ri-normalizzati + 3 nuovi campioni live-only, task #7–#12), con i limiti
  dichiarati in `docs/benchmarks/5.0/kraken-file-analysis.md` §4 (VM singola,
  fixture sintetici, 0 record DNS/TCP/UDP, falsi positivi dual-use ereditati).
  Il 2026-12-20 un'istanza CAPEv2 storica (Windows 11,
  snapshot `cape_clean`) aveva restituito `status=completed`,
  `provenance=detonation:cape:3`, 4 processi e 7 segnali su un batch di test,
  evidenza in `docs/benchmarks/5.0/raw/cape-live-2026-12-20/`: e' evidenza
  storica di laboratorio, non rieseguita il 2026-12-29 e non una prova di
  produzione. Il gate nativo Linux/KVM è **PASS** (2026-12-30, evidenza
  `kraken-native-vm-gate-2026-12-30.json`); guest Windows, `high_interaction`,
  escape/stress/concorrenza e Compose container restano aperti (vedi stato in
  testa e `KRAKEN_VM_RUNTIME.md`).
