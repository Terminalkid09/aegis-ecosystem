# Kraken native detonation — runtime, provider e handoff Console

Data: 2026-12-30 (aggiornato 2027-01-01). Worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`,
branch `5.0/par-kraken-analysis`, base `f103520` (provider `c26aac8`). Commit
di questa fase: `14c0872` (runtime/golden/gate), `57e0549` (provider/preflight),
`f33f7da` (default Compose/packaging/CLI), `17010e3` (UI nativa), più il commit
di documentazione/evidenze.

Questo documento descrive lo stato verificato e il contratto ancora valido per
il provider nativo, il runtime VM e la Console. Le modifiche di questa fase
riguardano: runtime QEMU/KVM (`qemu_vm_runtime.py`), adapter preflight
(`vm_preflight.py`), provider/orchestrazione (`native_detonation.py`), config,
worker/report, UI (`analysis.js`/`analysis.html`), default Compose/packaging/CLI
e test. I file `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py` e
`scenario.py` non sono stati modificati; `lab_*` resta la simulazione in-process
distinta dal runtime VM.

## 1. Stato verificato al 2026-12-30

- **Gate reale Linux/KVM: PASS.** Eseguito in WSL2 Ubuntu 24.04 con `/dev/kvm`,
  QEMU 8.2.2, golden image pre-provisionata e guest Linux disposable. Esito:
  `result=pass`, 7,74 s, campione benigno autorizzato
  `d270e8fcf990c5fbb03b4f93e4a128a143109b226fd624ba041298ecdebd7bf9`,
  `sample_executed=true`, `guest_network_devices=["lo"]`, 4 probe egress
  bloccati (`errno=101`), `qemu_network="none"`, albero processi
  (`kraken_sample`/`sleep`/`python3`), `executed_in_web_process=false`,
  `verdict=unknown`, `cleanup.verified=true`, `residuals=[]`, golden image SHA
  invariata, sessione rimossa, nessun processo residuo, preflight finale
  `available=true`. Evidenza:
  `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json`.
- **Gate provider reale: PASS.** `scripts/native_vm_provider_gate.py` con
  `run_native_detonation` + adapter `vm_preflight` sul runtime reale e golden
  image attestata: `result=pass`, 9,9 s, `status=completed`, `verdict=unknown`,
  isolamento `deny_by_default=true`, cleanup `verified`, artifacts
  `native_session`/`native_evidence`/`native_cleanup`. Evidenza:
  `docs/benchmarks/5.0/raw/kraken-native-provider-gate-2026-12-30.json`.
- **Fail-closed pre-attestazione:** prima dell'attestazione il preflight è
  `blocked` e `create_session` viene rifiutata; il manifest viene attestato
  `egress_verified=true` solo dopo il successo reale del gate.
- **Default `native`:** config (`DETONATION_PROVIDER=native`), `.env.example`,
  Compose root e `services/kraken`, packaging server Kraken, `aegisctl.sh/ps1`,
  `configure-server.ps1`, `packaging/cape/attach-kraken.sh` (disable → native).
  `http` e `cape` restano opt-in; CAPE non è rimosso.
- **UI aggiornata:** stati `not_available`/`blocked`/`queued`/`running`/
  `cancelled`/`partial`/`error`, provider, preflight, isolamento, cleanup
  verificato/residui, artifacts array, lifecycle, `executed_in_web_process`,
  separazione statico/dinamico; nessun badge verde per `clean`/`benign` legacy o
  per stati non completati.
- **Aggiornamento 2026-12-30 (sera) — boundary, guest `/2`, container:** guest
  agent portato a `kraken-reference-agent/2` (campione `nobody` con limiti
  PIDs/file/CPU, `host_boundary` senza mount condivisi/block device `loop*`,
  `guest_resources`, 7 probe egress, limite overlay 1024 MiB); golden image
  ricostruita (`0afbab16...71d98`) e runtime gate v2 PASS (13/13, 5,63 s);
  boundary gate reale 35/35 check PASS (18,13 s, 2 sessioni concorrenti + terza
  rifiutata, TTL e reset verificati, nessun processo/socket residuo); immagine
  `aegis-kraken:local` con QEMU e provider gate in container con `/dev/kvm`
  PASS (7,8 s); overlay Compose opt-in in dev e packaging con configurazione
  `docker-compose config -q` valida. Evidenze:
  `kraken-native-boundary-gate-2026-12-30.json`,
  `kraken-native-runtime-gate-v2-2026-12-30.json`,
  `kraken-native-container-provider-gate-2026-12-30.json`.
- **Non provato / bloccato:** guest Windows (manca golden image + agente
  Windows), `high_interaction` (altra sessione, non implementato qui),
  escape/stress e saturazione su host fisico, contatori firewall/tcpdump,
  `docker compose run` del gate (plugin Compose assente in WSL; usato
  equivalente `docker run`), browser/E2E e screen reader, review indipendente,
  rimozione CAPE.

## 2. Contratto runtime/provider (implementato)

`NativeVMDetonationProvider` e `orchestrate_detonation` in
`app/services/native_detonation.py` usano il protocollo `ManagedVMRuntime`
(`preflight`, `create_session`, `stage_sample`, `start`, `poll`,
`collect_evidence`, `cancel`, `cleanup`). `get_default_runtime()` restituisce
`get_default_qemu_runtime()` (`QemuKvmRuntime` in `qemu_vm_runtime.py`).

Stati provider: `not_available`, `blocked`, `queued`, `running`, `completed`,
`partial`, `error` (alias runtime normalizzati; `failed`/`cancelled` mappati in
esiti espliciti). Nessun fallback a `clean`/static: provider assente, errore,
timeout, cleanup non verificato o evidenza non valida lasciano il risultato
static-only con `limitations` esplicite. `executed_in_web_process` è sempre
`false` nel percorso nativo: il campione non viene mai eseguito o compilato nel
processo web.

### 2.1 `preflight()`

`QemuKvmRuntime.preflight_report()` restituisce: `status` (`available`/
`blocked`/`not_available`), `available`, `runtime_implemented`, `host_ready`,
`reason`, `reasons`, `checks` (KVM, binari, RAM, disco, manifest/golden image),
`limits` (`max_concurrent_vms=1`, `vm_timeout_seconds`, `vm_ttl_seconds`,
`memory_mb`, `cpus`, `max_sample_bytes`, `max_overlay_mb`,
`sample_max_pids`, `sample_max_file_mb`), `profiles.dynamic_analysis` e
`profiles.high_interaction`, `egress_policy` strutturato
(`mode: "deny_by_default"`, `verified`, `verified_at`, `evidence`),
`provisioning`, `snapshot_id`, `base_image_sha256`.
`vm_preflight.run_vm_preflight()` (read-only, usato da
`GET /api/v1/ops/runtime/vm-preflight`, `analysis-capabilities` e
`detonation_configured()`) è un adapter fail-closed su questo oggetto. Un
manifest assente/non approvato, SHA immagine errato, flag `golden_image` falso,
agente non supportato, `guest_os=windows` o `egress_verified` falso producono
`blocked`/`not_available`.

### 2.2 Golden image e manifest

La golden image Linux pre-provisionata si costruisce con
`scripts/native_vm_build_golden.py` (loop mount offline, agente
`/opt/kraken_agent.py`, `kraken-agent.service`, cloud-init/rete/snapd
mascherati, immagine `0444`). Il manifest richiede: `golden_image=true`,
`guest_agent="kraken-reference-agent/2"`, `approved=true`, `image_sha256`,
`guest_os=linux`, `isolation.egress_mode="deny_by_default"`,
`egress_verified=true` dopo i test negativi. Dettagli, comandi e provenienza in
`docs/KRAKEN_VM_RUNTIME.md`.

### 2.3 `create_session(RuntimeSessionRequest)`

Campi: `job_id`, `sample_sha256`, `filename`, `timeout_s`,
`profile="dynamic_analysis"` (unico profilo supportato). Crea overlay `qcow2`
nuovo dalla golden image read-only, directory sessione `0700`, audita job/SHA e
riserva uno slot (`max_concurrent_vms`, default 1). Rifiuta profili diversi,
SHA non valido, timeout fuori limite, slot esauriti o preflight non available.

### 2.4 `stage_sample(session_id, sample_path, sha256)`

Copia il campione in un disco raw per sessione read-only esposto come
`KRAKENSAMPLE`, verifica dimensione/SHA e prepara il disco config raw read-only
`KRAKENCONFIG` (JSON ≤4096 byte con SHA, dimensione, timeout, `session_id`).
Nessuna cartella host, socket, clipboard o USB viene esposta alla guest; il
percorso host del campione non è montato nella guest.

### 2.5 `start(session_id)` e `poll(session_id)`

`start` lancia QEMU/KVM con `-nic none`, `-sandbox on,obsolete=deny`, serial
log, timeout/TTL; `poll` restituisce `queued`/`running`/`completed`/`failed`/
`cancelled` con motivo. Un errore o TTL scaduto resta esplicito.

### 2.6 `collect_evidence(session_id)`

Legge il blocco JSON base64 bounded dal serial, valida marker, SHA-256,
`session_id`, solo `lo`, probe bloccati e `guest_agent`, poi normalizza con
`normalize_native_evidence`: `process_tree`, `dns_history`, `iocs`, `mitre`,
`behavior`, `runtime_observations`, `isolation`, `limitations`, provenance
`detonation:native:<session_id>`. Se `runtime_observations` è presente ma
`isolation.deny_by_default` è falso, la normalizzazione solleva errore. Verdetti
ammessi solo `malicious`/`suspicious`/`unknown`; `clean`/`safe`/`benign` diventano
`unknown` con motivo. Score assente = `None`/`—`, mai 0 inventato. Nessun byte raw
del campione, segreto host o dump di memoria.

### 2.7 `cancel` e `cleanup`

`cancel` termina la sessione e resta idempotente; Kraken registra timeout/cancel
come `partial` e chiama sempre cleanup. `cleanup` termina i processi della
sessione, rimuove directory/overlay/dischi, verifica l'assenza di processi
residui e rilascia lo slot; restituisce `status=verified`, `verified=true`,
`residuals=[]`. Cleanup non verificato degrada a `partial` senza verdict/score.

### 2.8 Audit e prerequisiti host

Audit JSONL per `analysis_job_id`/`sample_sha256` su create/stage/start/finish/
cleanup. Prerequisiti: Linux con `/dev/kvm`, QEMU 8.2+ (`qemu-system-x86_64`,
`qemu-img`, `timeout`), RAM/disco minimi, golden image approvata, work dir
scrivibile, nessuna rete guest. Il runtime nativo è Python stdlib e non richiede
CAPE o servizi esterni.

## 3. Handoff Console (implementato, verifica non-browser)

Modifiche applicate in `app/static/js/analysis.js` e `app/templates/analysis.html`:

- stati espliciti `not_available`, `blocked`, `queued`, `running`, `cancelled`,
  `partial`, `error` con messaggi che dichiarano assenza di verdetto dinamico e
  disponibilità del triage statico; nessun risultato dinamico per job non
  completati e nessun badge verde per `clean`/`benign` legacy o per stati non
  completati (badge verdi eliminati dal verdetto; stato job `completed` è info);
- visualizzazione di `provider`, `preflight`, `run_id`, `reason`, lifecycle,
  `artifacts` (oggetto o array con `kind`/`run_id`/`sha256`),
  `cleanup.status`/`cleanup.verified`/`cleanup.residuals` (con notice se
  residui), `executed_in_web_process=false`, `observations` e `isolation`
  (`qemu_network`, `deny_by_default`, `guest_network_devices`, probe bloccati);
- messaggi managed VM coerenti col preflight reale: profili bloccati se egress
  non verificato, non disponibili se manca golden image/KVM, con frase esplicita
  "not a VM sandbox" per il native lab;
- descrizione engine aggiornata a QEMU/KVM nativo (golden image disposable,
  nessun device di rete) o sandbox esterno esplicito; il campione non gira nel
  web process.

Test: `tests/unit/test_ui_k5.py` (incluso il nuovo controllo stati/isolation/
cleanup/artifacts e assenza di badge verdi per verdetti); `node --check
app/static/js/analysis.js` exit 0. **Non verificati:** browser/E2E Playwright,
screen reader, tastiera reale su questa build.

## 4. Deployment Compose e confini

Il default `native` in Compose/packaging passa le variabili runtime.
L'immagine `aegis-kraken` include `qemu-system-x86` e `qemu-utils` (Dockerfile)
e il gate provider in container `aegis-kraken:local` con `/dev/kvm` e golden
image read-only ha esito **PASS** (7,8 s; evidenza
`docs/benchmarks/5.0/raw/kraken-native-container-provider-gate-2026-12-30.json`).
Il Compose di default **non monta `/dev/kvm` né golden image/manifest**: su
tali deployment il preflight resta fail-closed e il triage statico funziona.
Per abilitare il runtime servono host Linux/KVM, mount `/dev/kvm` (gruppo `kvm`),
golden image/manifest read-only e work dir scrivibile; overlay
`docker-compose.native-vm.yml` in dev e packaging, esempio in
`docs/KRAKEN_VM_RUNTIME.md` §6. Resta **NOT TESTED** l'esecuzione su host
Linux/KVM dedicato e con worker/Compose di produzione: in WSL2 il plugin
Compose è assente e il gate è stato eseguito con `docker run` equivalente.

## 5. Criteri di rimozione CAPE — stato

| Criterio | Stato 2026-12-30 |
|---|---|
| 1. Runtime reale, preflight `runtime_implemented=true`/`available=true`, profilo dinamico ed egress verificati | **PASS** per `dynamic_analysis` Linux su host WSL2/KVM; `high_interaction` e Windows restano `not available`/blocked |
| 2. Ciclo end-to-end isolato con campione benigno, cleanup verificato e test negativi di isolamento | **PASS parziale**: gate reale con 4 probe e cleanup; escape, stress risorse, concorrenza reale e contatori firewall/host non eseguiti |
| 3. Provider nativo default/primario in capabilities, worker, packaging/CLI; nessun URL esterno richiesto | **PASS** per config/Compose/packaging/CLI; `http`/`cape` restano opt-in |
| 4. Migrazione/rimozione coordinata di `.env`, CLI, Compose, bundle `aegis-cape`, script/CI/installer | **NON ESEGUITO**: CAPE è ancora opt-in e i file legacy esistono |
| 5. Test nativi verdi, legacy CAPE archiviato, report `detonation:cape:*` leggibili | **PARZIALE**: test nativi/legacy verdi; CAPE non rimosso |
| 6. `pip_audit`, Ruff, JS, `ci_check.sh`, browser/E2E verdi dopo la rimozione | **NON ESEGUITO** dopo la rimozione (nessuna rimozione); check locali sì, browser/E2E no |

Conclusioni: **CAPE non va rimosso adesso**. La migrazione del default è
completata; la rimozione legacy resta un passo successivo subordinato ai criteri
2–6 e alla decisione sugli owner packaging/CI/Brain/docs.

## 6. Checklist residua prima di dichiarare disponibilità GA

1. Eseguire il gate su host Linux/KVM dedicato e con worker/Compose di
   produzione (QEMU nell'immagine, `/dev/kvm`, permessi/gruppo, mount read-only);
   il gate in container `aegis-kraken:local` è PASS su WSL2 con `docker run`
   equivalente, non con il worker/Compose di produzione.
2. Completare la matrice negativa di `KRAKEN_VM_RUNTIME.md`: boundary/reset/TTL/
   concorrenza sono PASS (35/35 su WSL2); restano escape controllati,
   saturazione CPU/RAM/disco/PID, host/LAN/Internet/IMDS/DNS con contatori
   firewall/tcpdump e cleanup dopo restart su host fisico.
3. Review di sicurezza indipendente sul tree congelato; browser/E2E e screen
   reader; benchmark overhead idle/on-demand.
4. Golden image Windows + agente Windows solo se e quando disponibili;
   `high_interaction` richiede un runtime dedicato.
5. Solo dopo: eventuale rimozione CAPE/pacchetti legacy e aggiornamento della
   claim matrix a disponibilità GA. Fino ad allora il claim resta "runtime
   nativo implementato e gate Linux/KVM PASS; supporto parziale/non GA".
