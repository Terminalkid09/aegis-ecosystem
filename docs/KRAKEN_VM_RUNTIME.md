# Kraken 5.0 — runtime VM QEMU/KVM: `dynamic_analysis` e `high_interaction` Deception

Data: 2026-12-30/31. Corsie: `5.0/par-kraken-analysis` (Parte A) e
`5.0/par-kraken-deception` (Parte B), unite in `feat/frontend-ux-5.0`.

> **Stato in una riga.** Il preflight read-only condiviso
> `GET /api/v1/ops/runtime/vm-preflight` valuta due profili indipendenti:
> `dynamic_analysis` (runtime QEMU/KVM di `qemu_vm_runtime.py`, golden
> manifest) e `high_interaction` (runtime Deception opt-in di `deception_vm.py`).
> Entrambi hanno prove live WSL/KVM PASS il 2026-12-30; nessuno dei due usa il
> ritirato native lab o un fallback in-process. Restano aperti guest Windows,
> escape/stress su host fisico, review indipendente e gate GA (vedi Parti A/B).

---

# Parte A — `dynamic_analysis` (corsia Analysis)

Data: 2026-12-30. Corsia: `5.0/par-kraken-analysis`. Ambito: runtime VM gestito
per File Analysis (`dynamic_analysis`) e preflight read-only condiviso.

> **Stato in una riga.** Gate reali Linux/KVM **PASS** il 2026-12-30: runtime
> v2 con agente `/2` (13/13 check, 5,63 s), boundary/reset/concorrenza
> (35/35 check, 18,13 s), provider in container `aegis-kraken:local` con
> QEMU e `/dev/kvm` (7,8 s); overlay Compose dev e packaging con configurazione
> valida. Restano **BLOCKED/NOT PROVEN** guest Windows, `high_interaction`
> (altra sessione), escape/stress e contatori firewall su host fisico,
> `docker compose run` del gate (plugin Compose assente in WSL) e review
> indipendente. Non è una dichiarazione di GA né di supporto malware/escape.

## 1. Architettura implementata

Implementazione: `services/kraken/app/services/qemu_vm_runtime.py`
(`QemuKvmRuntime`, solo standard library Python). Il client/provider Kraken è in
`services/kraken/app/services/native_detonation.py`; il bridge predefinito
`get_default_runtime()` restituisce `get_default_qemu_runtime()`.

Tecnica del confine di esecuzione:

1. **Golden image pre-provisionata.** Una immagine Linux (Ubuntu 24.04 minimal
   cloud image) viene personalizzata offline da
   `scripts/native_vm_build_golden.py` con loop mount: agente di riferimento in
   `/opt/kraken_agent.py`, unit `kraken-agent.service` abilitata, cloud-init /
   networkd-wait-online / snapd / unattended-upgrades mascherati. L'immagine
   sorgente non è modificata; la golden image è marcata `0444`.
2. **Overlay per sessione.** Ogni job crea un overlay `qcow2` nuovo con backing
   file la golden image read-only (`qemu-img create -f qcow2 -F qcow2 -b ...`),
   più una directory sessione `0700` con metadati e audit.
3. **Iniezione controllata del campione.** Il campione è copiato in un disco raw
   per sessione esposto alla guest come virtio-blk **read-only** con serial
   `KRAKENSAMPLE`. La configurazione JSON (massimo 4096 byte, SHA-256, dimensione,
   timeout, `session_id`) è un secondo disco raw **read-only** con serial
   `KRAKENCONFIG`. Nessuna cartella host, clipboard, USB, socket Docker o monitor
   QEMU è condivisa con la guest.
4. **Rete assente.** QEMU parte con `-nic none` e senza device di rete; dentro la
   guest esiste solo `lo`. L'agente esegue 7 probe negativi (TCP 1.1.1.1:80,
   8.8.8.8:53, 169.254.169.254:80, UDP 1.1.1.1:53, gateway host
   `172.17.0.1`/`10.0.2.2`/`192.168.1.1`) e li riporta bloccati.
5. **Esecuzione e raccolta.** L'agente copia il campione dal disco read-only in
   `/tmp/kraken_sample`, verifica lo SHA-256, lo esegue come `nobody` con
   `RLIMIT_NPROC=64`, `RLIMIT_FSIZE=64 MiB`, `RLIMIT_NOFILE=128` e `RLIMIT_CPU`,
   registra l'albero processi procfs e stdout/stderr bounded, raccoglie
   `host_boundary` e `guest_resources`, esegue i probe e pubblica un blocco JSON
   base64 bounded sul serial `ttyS0`. Poi spegne la guest.
6. **Validazione fail-closed lato host.** Il runtime verifica marker serial,
   SHA-256 del campione, `session_id`, `guest_network_devices == ["lo"]`, tutti i
   7 probe bloccati, `sample_run_as == "nobody"`, `host_boundary` pulito
   (nessun mount condiviso, fstype host assente, block device senza `loop*`) e
   `guest_resources` coerenti con memoria/CPU; `guest_agent ==
   "kraken-reference-agent/2"`. In assenza di esito valido la sessione è
   `failed`/`partial`, mai `clean`.
7. **Hardening QEMU.** `-machine q35,accel=kvm -cpu host -no-user-config
   -nodefaults -no-reboot -display none -monitor none -sandbox
   on,obsolete=deny`; `timeout -k 5` limita il TTL; ambiente host ridotto
   (`PATH` sicuro, `HOME`/`TMPDIR` nella sessione).
8. **Cleanup verificato.** Stop dei processi della sessione con SIGKILL, rimozione
   della directory sessione, controllo processi residui in `/proc`, rilascio
   slot; la golden image non viene mai modificata (SHA prima/dopo confrontato).
   Audit JSONL per `analysis_job_id`/`sample_sha256`. L'overlay per sessione è
   limitato da `KRAKEN_NATIVE_VM_MAX_OVERLAY_MB` (default 1024): al superamento
   la sessione viene terminata e marcata `failed` fail-closed.

### Cosa non fa

- Non è un sandbox antivirus né una prova contro malware reale: il guest agent
  di riferimento osserva solo procfs/stdout/stderr e assenza di rete; non c'è
  telemetria syscall, memory forensics, packet capture o kernel instrument.
- Non supporta ancora guest Windows: il runtime richiede una golden image con
  agente preinstallato compatibile; non esistendo un agente Windows, il
  manifest `guest_os=windows` viene rifiutato.
- Non implementa `high_interaction` (desktop interattivo): il profilo resta
  `not available` con motivo esplicito.
- Non esegue escape test, stress CPU/RAM/disco/PID, saturazione concorrenza reale
  né test su host fisico dedicato: vedi §6.

## 2. Preflight, API e UI

`GET /api/v1/ops/runtime/vm-preflight` (`ops:read`) usa
`app/services/vm_preflight.py`, adapter read-only sul preflight del runtime:

- `platform`, `status` (`available`/`blocked`/`not_available`), `available`,
  `runtime_implemented`, `host_ready`, `reason`, `reasons`;
- `checks`: `/dev/kvm` utilizzabile, binari `qemu-system-x86_64`/`qemu-img`/
  `timeout`, RAM/disco minimi, manifest/golden image;
- `limits`: `max_concurrent_vms`, `vm_timeout_seconds`, `vm_ttl_seconds`,
  `memory_mb`, `cpus`, `max_sample_bytes`, `max_overlay_mb`, `sample_max_pids`,
  `sample_max_file_mb`;
- `profiles`: `dynamic_analysis` e `high_interaction` con stato e motivo;
- `egress_policy`: `{mode: "deny_by_default", verified, verified_at, evidence,
  reason}` — `verified=true` solo con attestazione nel manifest;
- `snapshot_id`, `base_image_sha256`, `provisioning`.

`GET /api/v1/ops/analysis-capabilities` espone `managed_vm_profiles` derivato dallo
stesso preflight. Con `DETONATION_PROVIDER=native` (default in config,
`.env.example`, Compose root/server, packaging/CLI) l'engine `detonation` è
available solo se il preflight reale è available; altrimenti `not_available`/
`blocked` con motivo. `http` e `cape` restano opt-in e non sbloccano i profili
VM gestiti.

La UI `analysis.html`/`analysis.js` mostra provider, preflight, isolamento
(`deny_by_default`, `guest_network_devices`, probe), `cleanup.verified`/
`residuals`, artifacts (anche array con `kind`/`run_id`/`sha256`),
`executed_in_web_process=false`, lifecycle e stati `not_available`, `blocked`,
`queued`, `running`, `cancelled`, `partial`, `error`. Nessun badge verde per
`clean`/`benign` legacy o per stati non completati; lo stato del job non è un
verdetto di sicurezza.

## 3. Build golden image e manifest

Comando (Linux/KVM, root, QEMU tools e loop device disponibili):

```bash
cd services/kraken
python3 scripts/native_vm_build_golden.py \
  --base-image /path/ubuntu-24.04-minimal-cloudimg-amd64.img \
  --output-image /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2 \
  --manifest /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2.manifest.json \
  --snapshot-id kraken-ubuntu-24.04-golden-2026-12-29 \
  --work-dir /var/lib/kraken-native-gate/work
```

Il manifest generato (`schema=2`) contiene `snapshot_id`, `guest_os=linux`,
`guest_version`, `golden_image=true`, `guest_agent="kraken-reference-agent/2"`,
`image_sha256`, `source_image`, `source_image_sha256`, `approved`, `approved_by`,
`approved_at` e `isolation` con `egress_mode="deny_by_default"`,
`egress_verified=false` finché il gate non esegue i probe. Il runtime richiede
tutti questi campi; un manifest non attestato produce `blocked` e
`create_session` viene rifiutata.

Immagini e provenienza usate nel gate 2026-12-30:

- sorgente: `ubuntu-24.04-minimal-cloudimg-amd64.img`, SHA-256
  `998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60`;
- golden image Linux ricostruita con agente `/2` e filtro `loop*`: SHA-256
  `0afbab16a4d24ba49bf72a4fdac32037707c48a9444f34eec8d2963fa8e71d98`;
- snapshot id: `kraken-ubuntu-24.04-golden-2026-12-30`.
- (storico pre-`/2`: SHA `8beafd91bdfb42485e53681387ee71c48afeb508e26a7e368a6e12d2522735fd`,
  evidenza `kraken-native-vm-gate-2026-12-30.json`.)

## 4. Gate reale 2026-12-30 (WSL2 Ubuntu, `/dev/kvm`)

Ambiente: WSL2 Linux 6.6.87.2, Python 3.12.3, QEMU 8.2.2, `/dev/kvm`
utilizzabile. Comando:

```bash
cd /mnt/c/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis/services/kraken
python3 scripts/native_vm_gate.py verify \
  --work-dir /var/lib/kraken-native-gate/work \
  --base-image /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2 \
  --manifest /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2.manifest.json \
  --evidence-output /var/lib/kraken-native-gate/evidence/runtime-gate.json \
  --job-id analysis-native-gate-golden-1
```

Esito registrato: `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json`
(SHA-256 file `77ebeb57a78e51cfa3a84e312c4d48ed03ec04e193bf47ed4390a6ae4959824c`).
Risultato: `result="pass"`, durata totale 7,74 s (boot+esecuzione+cleanup
~7,5–7,7 s), sessione `native-daeba32dedde4369`, campione benigno autorizzato
`benign_probe.sh` SHA-256
`d270e8fcf990c5fbb03b4f93e4a128a143109b226fd624ba041298ecdebd7bf9`.

Check veri nel file di evidenza:

- `pre_attestation_fail_closed=true`: prima dell'attestazione il preflight è
  `blocked` e `create_session` viene rifiutata;
- `sample_executed=true`, `sample_sha256=true`, `executed_in_web_process_false=true`,
  `guest_network_devices_loopback_only=true`, `qemu_network_none=true`;
- `all_egress_probes_blocked=true`: 4 probe bloccati (`errno=101`);
- `process_tree_observed=true`: albero con `kraken_sample`, `sleep`, `python3`;
- `verdict_unknown=true`: nessun verdetto `clean`/`safe`, `score` assente;
- `cleanup_and_base_integrity=true`: `cleanup.status=verified`, `residuals=[]`,
  golden image SHA invariata, directory sessione rimossa, nessun processo
  residuo; preflight finale `available=true`.

Il gate esegue anche il fail-closed prima di attestare il manifest e aggiorna
l'attestazione `egress_verified=true` solo dopo il successo, con
`verified_at`/`evidence` finali.

Verifica del percorso provider reale (`run_native_detonation` + adapter
`vm_preflight`, non solo runtime):

```bash
cd services/kraken
python scripts/native_vm_provider_gate.py \
  --work-dir /var/lib/kraken-native-gate/work \
  --base-image /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2 \
  --manifest /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2.manifest.json \
  --evidence-output /var/lib/kraken-native-gate/evidence/provider-gate.json
```

Eseguito il 2026-12-30 con le dipendenze Python minime in una venv WSL
temporanea: esito `result=pass`, 9,9 s, `provider=kraken-native`,
`status=completed`, `verdict=unknown`, isolamento `deny_by_default=true`,
4 probe bloccati, cleanup `verified`/`residuals=[]`, sessione rimossa, artifacts
`native_session`/`native_evidence`/`native_cleanup`. Evidenza:
`docs/benchmarks/5.0/raw/kraken-native-provider-gate-2026-12-30.json` (SHA-256
`22391e57bd4d6f26bcede3c1eb4e63f35fe5c438d54cd0b9e56af4e6b5319997`).

### Aggiornamento sera 2026-12-30 — agente `/2`, boundary e container

- **Runtime gate v2 (13/13 check, 5,63 s):** golden ricostruita con agente
  `/2` e filtro `loop*`; `guest_resources`: `memory_total_kb=984156`,
  `cpu_count=2`, `sample_uid/gid=65534`, `sample_max_pids=64`,
  `sample_max_file_mb=64`; `host_boundary`: nessun mount condiviso, fstype host
  assenti, block device `vda/vdb/vdc`; `sample_run_as=nobody`; 7 probe egress
  bloccate. Evidenza:
  `docs/benchmarks/5.0/raw/kraken-native-runtime-gate-v2-2026-12-30.json`.
- **Boundary/reset/concorrenza (35/35 check, 18,13 s):**
  `scripts/native_vm_boundary_gate.py` con `memory_mb=512`, `cpus=1`,
  `max_concurrent=2`: 2 sessioni concorrenti reali completate, terza rifiutata,
  TTL fail-closed con cleanup, marker assente dopo reset, overlay nuovo,
  `guest_memory_matches_cap=true` (469188 KB), `guest_cpu_matches_cap=true`,
  limiti PID/file verificati, `qemu_cmdline_isolated=true`,
  `qemu_no_network_sockets=true`, `qemu_rss_bounded=true`, golden SHA invariata,
  nessun processo QEMU residuo. Evidenza:
  `docs/benchmarks/5.0/raw/kraken-native-boundary-gate-2026-12-30.json`.
- **Container reale:** `aegis-kraken:local` include `qemu-system-x86` e
  `qemu-utils`; `native_vm_provider_gate.py` in container con
  `--device /dev/kvm --group-add 993`, golden read-only e volume di lavoro:
  `result=pass`, 7,8 s (evidenza
  `docs/benchmarks/5.0/raw/kraken-native-container-provider-gate-2026-12-30.json`,
  SHA-256 `b88e1c2cecc130fca65ae361113790f8bdb59289761e3eca1c3b849033d16b22`).

## 5. Variabili runtime

- `KRAKEN_NATIVE_VM_WORK_DIR` (default `/var/lib/kraken/native-vm`): directory
  sessione/audit; deve essere scrivibile dal processo Kraken.
- `KRAKEN_NATIVE_VM_BASE_IMAGE`: percorso golden image read-only.
- `KRAKEN_NATIVE_VM_MANIFEST`: percorso manifest approvato.
- `KRAKEN_NATIVE_VM_TIMEOUT_S` (300), `KRAKEN_NATIVE_VM_TTL_S` (900),
  `KRAKEN_NATIVE_VM_MAX_CONCURRENT` (1), `KRAKEN_NATIVE_VM_MEMORY_MB` (1024),
  `KRAKEN_NATIVE_VM_CPUS` (2), `KRAKEN_NATIVE_VM_MAX_SAMPLE_BYTES` (67108864).
- `KRAKEN_NATIVE_VM_MAX_OVERLAY_MB` (1024), `KRAKEN_NATIVE_VM_SAMPLE_MAX_PIDS`
  (64), `KRAKEN_NATIVE_VM_SAMPLE_MAX_FILE_MB` (64).
- Opzionali: `KRAKEN_NATIVE_VM_QEMU_BIN`, `KRAKEN_NATIVE_VM_QEMU_IMG_BIN`,
  `KRAKEN_NATIVE_VM_TIMEOUT_BIN`, `KRAKEN_NATIVE_VM_KVM_DEVICE`,
  `KRAKEN_NATIVE_VM_MIN_RAM_MB`, `KRAKEN_NATIVE_VM_MIN_DISK_MB`,
  `KRAKEN_NATIVE_VM_MAX_SERIAL_BYTES`.

## 6. Deployment Compose: requisiti e limiti attuali

Il default Compose/packaging usa `DETONATION_PROVIDER=native` e passa le
variabili `KRAKEN_NATIVE_VM_*`; l'immagine `aegis-kraken` ora include
`qemu-system-x86`/`qemu-utils`, ma il compose base **non monta `/dev/kvm` né la
golden image** per restare fail-closed. Su un host senza overlay il preflight
risponde `not_available`/`blocked` e il triage statico resta disponibile, senza
fallback silenzioso.

L'overlay opt-in (fornito in `services/kraken/docker-compose.native-vm.yml` e
`packaging/server/kraken/docker-compose.native-vm.yml`) aggiunge per il servizio
API solo `/dev/kvm`, il gruppo KVM (`KRAKEN_KVM_GID`), golden/manifest read-only,
volume di lavoro e il servizio gate con profilo `native-vm-gate`:

```bash
KRAKEN_KVM_GID=$(stat -c %g /dev/kvm) docker compose \
  --env-file /etc/aegis/kraken.env \
  -f docker-compose.yml -f docker-compose.native-vm.yml up -d
```

Impostare `KRAKEN_NATIVE_VM_HOST_BASE_DIR` sulla directory ospite che contiene
`kraken-ubuntu-24.04-golden.qcow2` e il relativo manifest approvato. Il gate in
container si esegue con `--profile native-vm-gate run --rm
aegis-kraken-native-vm-gate` (o `kraken_native_vm_gate` in dev).

**Verifiche 2026-12-30:** build reale `aegis-kraken:local` con QEMU; gate
provider in container con `/dev/kvm` e mount read-only PASS (7,8 s);
`docker-compose config -q` valido per i compose dev e packaging, base e overlay.
In WSL2 il plugin Compose non è installato, quindi il gate è stato eseguito con
`docker run` equivalente e non con `docker compose run`; l'esecuzione del
servizio gate tramite Compose resta da fare su host con plugin Compose. Docker
Desktop/Windows non espone KVM e resta `not_available`.

Per l'esecuzione su host fisico restano da verificare: permessi/gruppo KVM,
saturazione risorse, escape controllato, contatori firewall/tcpdump e review
indipendente.

## 7. Matrice di accettazione

| Prova | Criterio | Stato 2026-12-30 |
|---|---|---|
| Preflight reale | host KVM: `available=true` con `runtime_implemented=true` solo dopo provisioning; non attestato → `blocked` | **PASS** su WSL2/KVM; fail-closed pre-attestazione verificato in gate |
| Lifecycle VM | creazione da golden, stage SHA, avvio, poll, timeout, stop, cleanup | **PASS** nel gate (7,74 s, cleanup `verified`, residui vuoti) |
| Isolamento rete negativo | solo `lo`, nessun device di rete, probe TCP/UDP bloccati | **PASS** (7 probe, `errno=101`, `-nic none`, incluso gateway host); tcpdump/firewall contatori e LAN/host reali non misurati |
| Isolamento host negativo | nessun filesystem/socket/clipboard/USB/processo host; escape falliti | **PARZIALE / NOT PROVEN**: nessun device condiviso e `-sandbox on`; escape test e review indipendente non eseguiti |
| Limiti risorse | CPU/RAM/storage/PID misurati e limitati; saturazione senza impatto host | **PASS nel gate boundary** (memoria 512 MiB → 469188 KB, 1 CPU, limiti `/proc/self/limits`, overlay 1024 MiB, RSS QEMU bounded); stress/OOM reali su host fisico non eseguiti |
| Reset e concorrenza | overlay nuovo, golden invariata, marker assente dopo reset, seconda VM rifiutata | **PASS nel gate boundary**: 2 sessioni concorrenti reali completate, terza rifiutata, marker assente, overlay nuovo, TTL fail-closed con cleanup |
| Evidenza | SHA, processo, output bounded, cleanup, nessun segreto | **PASS** nei gate runtime v2, boundary e container e nei test unitari (11) |
| Guest Windows | golden image Windows pre-provisionata + agente compatibile | **BLOCKED**: agente Windows non disponibile; manifest `windows` rifiutato |
| `high_interaction` | desktop interattivo isolato | **BLOCKED**: altra sessione/ownership, non implementato qui, preflight `not available` |
| Compose/container | runtime dentro immagine confezionata con `/dev/kvm` e QEMU | **PASS via container `docker run` + config overlay valido**; `docker compose run` non eseguito per assenza plugin Compose in WSL (vedi §6) |
| Browser/E2E, screen reader | UI verificata in browser reale e con screen reader | **NOT TESTED** in questa corsia |

## 8. Cosa resta per il gate completo (host dedicato / review)

1. Prova su host Linux/KVM dedicato (non WSL condiviso) con QEMU nell'immagine o
   worker dedicato, utente/gruppo `kvm`, mount read-only della golden image.
2. Eseguire e registrare la checklist negativa completa: host/LAN/Internet/IMDS/DNS
   con contatori firewall/tcpdump, filesystem/processi host, tentativi di escape
   controllati, saturazione CPU/RAM/disco/PID, reset marker, due sessioni
   concorrenti, cleanup dopo errore/timeout/restart.
3. Review di sicurezza indipendente sul tree congelato e verifica browser/E2E.
4. Solo dopo: eventuale golden image Windows + agente, profilo `high_interaction`,
   decisione su rimozione CAPE/pacchetti legacy e claim GA.

Il native lab (`lab_*`) resta una simulazione in-process distinta
(`guest_isolation=false`, `shared_host_loopback=true`) e non è un sostituto del
runtime VM. K4b cyber-range multi-host, K7 HA/Kubernetes e failover multi-host
restano fuori da questo gate e richiedono host/risorse indipendenti.

---

# Parte B — `high_interaction` (corsia Deception)

Data: 2026-12-26; aggiornato 2027-01-01. Ambito: Deception high-interaction e
contratto preflight condiviso con Analysis. Il profilo Analysis
`dynamic_analysis` è implementato dal runtime QEMU/KVM separato documentato
nella Parte A; questo runtime Deception non lo abilita e non modifica i file
Analysis.

## Stato attuale (2026-12-31)

- **Runtime Deception high-interaction implementato** in
  `services/kraken/app/services/deception_vm.py` (QEMU/KVM, VM disposable,
  overlay qcow2 da immagine base, TTL, reset, stop, cleanup, serial ring
  buffer one-way letto via QMP + stato QMP read-only).
- **API**: `GET/POST /api/v1/ops/deception/vm`,
  `POST /api/v1/ops/deception/vm/{id}/reset`,
  `DELETE /api/v1/ops/deception/vm/{id}`,
  `GET /api/v1/ops/deception/vm/{id}/serial` (admin-only, tail max 8 KiB).
  Dettagli RBAC/audit in `docs/KRAKEN_RBAC.md`.
- **Provisioning guidato e idempotente**:
  `services/kraken/scripts/provision_deception_vm.py` crea/riusa immagine base
  Debian genericcloud gratuita (download HTTPS + verifica SHA512SUMS), chiave
  SSH ed25519, seed cloud-init NoCloud (`cloud-localds`) e file
  `deception-vm.env`, senza avviare VM né modificare l'immagine base.
- **Guest desktop RDP**: `services/kraken/scripts/build_deception_desktop_image.py`
  costruisce in ambiente Linux/KVM una base Debian 12 con XFCE + xrdp
  (pacchetti, chiave `ssl-cert` leggibile da xrdp, marker seriale di boot);
  `provision_deception_vm.py --desktop-rdp --rebuild-desktop` la genera e
  produce seed/env dedicati. Dal 2026-12-31 l'immagine desktop usa l'identità
  workstation `ws-fin-014` / utente `jmorris`, disco 64 GiB, chiave SSH
  ed25519 bakeata e documenti decoy; cloud-init e seed NoCloud non sono
  presenti a runtime. La VM espone SSH e RDP solo su porte host effimere in
  loopback tramite `DECEPTION_VM_EXTRA_PORTS=3389` (il default 22 resta sempre
  esposto). Il container RDP resta banner-only e non è una VM.
- **Camouflage hardware KVM (2026-12-31, hardening)**: `deception_hardware.py`
  definisce una identità unica condivisa da builder e runtime: SMBIOS Dell
  OptiPlex 7090, ACPI OEM `DELL`/`OPTIPLEX` su tutte le tabelle generate,
  DMI type 4 `Intel(R) Corporation` / `Intel(R) Core(TM) i7-11700`, BIOS AMI
  F4a, disco SATA `SanDisk SD8SBAT-064G-1122` 64G, NIC Intel `e1000e` con MAC
  `3c:52:82:1a:4f:c7` su rete decoy `10.20.30.0/24` (host `10.20.30.1`,
  guest `10.20.30.52`, DNS `10.20.30.10`, search `acme.local`), VGA
  `ati-vga`, CPU `host,kvm=off,-hypervisor,model-id=Intel(R) Core(TM) i7-11700 CPU @ 2.40GHz`,
  `-nodefaults`, `-no-user-config` e `-sandbox on,obsolete=deny,spawn=deny`. L'immagine desktop
  scrive `/etc/systemd/network/10-decoy-estate.network` e un
  `/etc/resolv.conf` statico, e rimuove il netplan di cloud-init. I dischi
  `virtio` restano solo nel build temporaneo dell'immagine; la sessione
  runtime non espone dispositivi virtio, 9p/virtiofs o seriale su file. Il
  camouflage alza il costo del rilevamento anti-VM ma non rende la VM
  indistinguibile: restano feature flag CPU, creator ID ACPI `BXPC` in 6
  tabelle (non sovrascrivibile da QEMU 8.2.2), side channel ACPI/timing,
  assenza di Internet per design (restrict=on: egress bloccato anche con
  default route verso il gateway slirp) e il fatto che l'immagine è Debian,
  non Windows; DMI type 17 (RAM) non è configurabile da QEMU 8.2.2 e resta
  generico.
- **Protocolli honeypot SMTP/MySQL/Redis**: aggiunti tre sensori emulati
  (`honeypot/sensors/smtp_sensor.py`, `mysql_sensor.py`, `redis_sensor.py`)
  con profilo `enterprise-decoy` a 9 sensori; dialogo emulato, nessuna
  consegna mail né esecuzione SQL/Redis. Prova live disposable 2026-12-30:
  `ok=true`, 9/9 sensori `listening`, 3 eventi ingeriti (SMTP/MySQL/Redis),
  cleanup pulito, stack condiviso invariato 20/20; evidenza
  `docs/benchmarks/5.0/raw/kraken-protocols-live-2026-12-30.json`.
- **Probe confini 2026-12-30**: container disposable (rete internal,
  `read_only`, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, nessun
  socket Docker, canary host/gateway/LAN, TEST-NET/metadata/DNS) e guest VM
  (egress host/LAN/Internet/metadata/DNS, pivot verso porte host, mount
  condivise, virtio-ports/guest agent) entrambi con esito negativo atteso e
  cleanup pulito; evidenze raw
  `raw/kraken-security-container-2026-12-30.json` e
  `raw/kraken-security-vm-2026-12-30.json`, sintesi
  `docs/benchmarks/5.0/kraken-deception-security.md`. Il compose
  `services/kraken/docker-compose.yml` dichiara ora `cap_drop: ALL`,
  `no-new-privileges:true` e limiti mem/cpu/pids per `kraken_sensors`.
- **Preflight**: `GET /api/v1/ops/runtime/vm-preflight` resta read-only e
  riporta `profiles.high_interaction` disponibile solo se
  `DECEPTION_VM_ENABLED=true`, host KVM/RAM/disco idonei e configurazione
  valida; `profiles.dynamic_analysis` è valutato dal runtime QEMU/KVM (Parte A). La risposta
  include `deception_vm` con check e policy.
- **Prova live 2026-12-30 (base SSH)** su WSL Ubuntu (KVM via `wsl -u root`,
  QEMU 8.2.2, Debian 12 genericcloud qcow2 3 GiB, seed cloud-init): **27/27
  check PASS, exit 0** (dettagli sotto). La prova desktop RDP è separata e
  descritta più sotto.
- **Benchmark overhead 2026-12-30**: `scripts/benchmark_deception_vm.py` su
  WSL2/KVM (Debian 12 genericcloud, 1 vCPU/1024 MiB) -> **22/22 check PASS,
  exit 0**; start API 0,14–0,21 s, boot al banner SSH ~8,5–9,0 s, RSS idle
  ~384–399 MiB, CPU idle 0,5–0,75% di un core, reset API 0,25–0,27 s, stop API
  0,07–0,09 s, TTL 10 s fermato in 10,165 s con cleanup pulito; immagine base
  invariata. Dettagli in `docs/benchmarks/5.0/kraken-deception-vm.md`.
- **Limiti residui dichiarati**: il runtime Deception non abilita `dynamic_analysis` Analysis (valutato dal runtime QEMU/KVM, Parte A);
  escape/stress del hypervisor (CVE/fuzzing), stress multi-configurazione e
  misura dell'overhead host completo non eseguiti; niente immagine Windows
  preconfezionata (l'operatore fornisce media e licenza; la base Linux desktop
  XFCE/xrdp è costruita dallo script e provata live, non versionata nel repo);
  KVM deve essere accessibile al processo Kraken (in WSL solo root, utente
  normale `ilysm` non è nel gruppo `kvm`); niente claim di gate K3b completo o
  GA finché review sicurezza indipendente e prove residue non sono chiuse.

## Configurazione

Variabili `Settings` (`app/core/config.py`), tutte opt-in:

| Variabile | Default | Vincoli / significato |
|---|---|---|
| `DECEPTION_VM_ENABLED` | `false` | KVM pronto non avvia nulla finché non è `true` |
| `DECEPTION_VM_BASE_IMAGE` | `""` | path immagine qcow2 operatore/script; non modificata |
| `DECEPTION_VM_SEED_ISO` | `""` | seed cloud-init NoCloud opzionale (read-only); per il desktop `--desktop-rdp` resta vuoto: chiave SSH e file decoy sono bakeati nell'immagine |
| `DECEPTION_VM_WORK_DIR` | `DATA_DIR/deception_vm` | directory runtime; creata solo allo start |
| `DECEPTION_VM_BIND_HOST` | `127.0.0.1` | deve restare loopback; altro valore blocca il profilo |
| `DECEPTION_VM_GUEST_PORT` | `22` | porta decoy nella guest esposta solo su loopback |
| `DECEPTION_VM_EXTRA_PORTS` | `""` | porte guest aggiuntive separate da virgola (es. `3389` per xrdp); ognuna ottiene un hostfwd loopback effimero e compare in `forwards`/status |
| `DECEPTION_VM_MEMORY_MB` | `2048` | 512–4096 MiB; il provisioning desktop usa 3072 MiB e 2 vCPU di default |
| `DECEPTION_VM_CPUS` | `1` | 1–2 vCPU |
| `DECEPTION_VM_TTL_SECONDS` | `900` | default 10–900 s; richiesta API entro lo stesso range |

Limiti fissi: `max_concurrent_vms=1`, TTL/run massimo 900 s, disco virtuale
base massimo 80 GiB (`qemu-img info`; l'immagine desktop è 64 GiB), overlay
per istanza massimo 8 GiB (watchdog `disk_quota_exceeded`), serial ring QMP
256 KiB, `vm_timeout_seconds=300` dichiarato nel preflight, porte host
effimere solo su `127.0.0.1`.

### Provisioning guidato

```sh
# Sul nodo Linux/KVM con permessi su /dev/kvm e qemu-system-x86_64, qemu-img,
# cloud-localds, ssh-keygen:
sudo python3 services/kraken/scripts/provision_deception_vm.py \
  --output-dir /var/lib/kraken/deception-vm

# Lo script stampa un JSON con base_image, seed_iso, ssh_key, env_file.
# Caricare deception-vm.env nel processo Kraken e riavviare; poi:
#   GET  /api/v1/ops/runtime/vm-preflight  -> high_interaction available
#   POST /api/v1/ops/deception/vm          -> avvia una VM disposable
```

Ri-eseguire lo script è idempotente: riusa immagine e chiave esistenti,
rigenera solo `user-data`/`meta-data`/`seed.iso`/`deception-vm.env`. Con
`--base-image /path/immagine.qcow2` usa un'immagine qcow2 dell'operatore senza
download; `--check-only` verifica solo i prerequisiti.

Per la guest desktop Linux RDP (Debian 12 XFCE + xrdp) lo script può costruire
e rigenerare la base dedicata (richiede privilegi root/sudo in Linux, QEMU e
`virt-customize`/toolchain cloud-image come da script; in WSL è stato eseguito
con `wsl -u root`):

```sh
sudo python3 services/kraken/scripts/provision_deception_vm.py \
  --output-dir /var/lib/kraken/deception-vm \
  --desktop-rdp --guest-password '<decoy-password>' --rebuild-desktop
```

Il builder installa XFCE/xrdp, aggiunge `xrdp` al gruppo `ssl-cert` e verifica
che `key.pem` sia leggibile (senza questo fix xrdp faceva fallback a RDP
security con `MAC checksum error`). Il file `deception-vm.env` risultante
imposta `DECEPTION_VM_EXTRA_PORTS=3389`; al primo avvio la VM espone SSH (22) e
RDP (3389) su due porte host effimere distinte, entrambe solo `127.0.0.1`.

Per Windows o altre guest l'operatore fornisce un'immagine qcow2 con
licenza/media propri, un seed con credenziali decoy e imposta le porte extra
opportune in `DECEPTION_VM_EXTRA_PORTS`. La password decoy della prova è un
segreto di laboratorio e non va riusata né committata.

### Policy di lancio e sicurezza

`build_qemu_command()` genera un comando fisso e testato:

- `-machine q35,accel=kvm,x-oem-id=DELL,x-oem-table-id=OPTIPLEX`,
  `-cpu host,kvm=off,-hypervisor`, `-smp` e `-m` entro i limiti; SMBIOS Dell
  OptiPlex 7090 e type 4 Intel i7-11700, `-nodefaults`, SATA (`ide-hd`, disco
  SanDisk SD8SBAT-064G-1122), `e1000e`, `ati-vga`,
  `-sandbox on,obsolete=deny,spawn=deny` (QEMU seccomp; `elevate` non
  supportato da QEMU 8.2.2 WSL);
- disco: overlay qcow2 disposable in
  `<work_dir>/instances/<vm_id>/overlay.qcow2` creato con
  `qemu-img create -f qcow2 -F qcow2 -b <base>`; l'immagine base non viene
  mai aperta in scrittura;
- seed cloud-init opzionale montato `readonly=on`, `ide-cd` (solo per base
  SSH/operatore; il desktop non riceve seed a runtime);
- rete: `-netdev user,id=net0,net=10.20.30.0/24,host=10.20.30.1,dhcpstart=10.20.30.52,dnssearch=acme.local,restrict=on`
  con un `hostfwd=tcp:127.0.0.1:<port>-:<guest_port>` per la porta decoy 22 e
  per ogni porta in `DECEPTION_VM_EXTRA_PORTS`; `restrict=on` nega ogni egress
  della guest verso host, LAN, Internet e DNS (resta solo il gateway slirp
  interno all'istanza); le uniche porte esposte sono i forward inbound in
  ascolto su loopback (`forwards` in start/status, porte host effimere
  distinte);
- nessuna condivisione host: niente `virtfs`/9p/virtiofs, niente cartelle
  host, clipboard, USB, socket Docker o virtio-serial;
- display assente, monitor `none`, serial console su ring buffer QEMU
  (`-chardev ringbuf,id=kraken-serial,size=262144 -serial chardev:kraken-serial`)
  letto via QMP `ringbuf-read` (nessun file `serial.log`), QMP su socket Unix
  `<instance>/qmp.sock`;
- `-no-reboot`; processo QEMU avviato in sessione separata, PID e stato in
  `<work_dir>/active.json` (0600); directory istanza 0700;
- watchdog: oltre al TTL controlla l'uscita del processo QEMU (`process_exited`)
  e la quota dell'overlay (`disk_quota_exceeded`, 8 GiB), fermando e pulendo
  la sessione; `status()` fa anche reap del processo terminato;
- telemetria: ring buffer serial bounded da 256 KiB (guest → host one-way) e
  stato QMP read-only (`query-status`); nessun guest agent e nessun canale di
  comando host → guest nel runtime.

Lifecycle: `start` crea una nuova sessione (409 se una è già attiva; 503 se il
profilo non è available; 422 TTL non valido); `reset` elimina overlay/
directory e riavvia la stessa `vm_id` con generazione incrementata e nuovo
overlay/porta (stato guest precedente scartato); `stop` esegue QMP quit,
attende/termina il processo e rimuove directory e stato; un watchdog TTL
termina e pulisce la sessione allo scadere; `atexit` esegue cleanup allo
shutdown; al riavvio eventuali stato/processi orfani riconosciuti dal marker
`kraken-vm-<id>` vengono terminati e la directory rimossa. È un manager
single-process (un solo worker Kraken); non c'è adozione multi-worker né
persistenza della sessione tra riavvii.

## Preflight e contratto condiviso

`GET /api/v1/ops/runtime/vm-preflight` (`ops:read`, read-only; non crea
directory, non avvia socket/VM):

- `platform`, `available` (solo idoneità host: Linux + `/dev/kvm` R/W +
  RAM ≥ 2 GiB + disco ≥ 5 GiB su `DATA_DIR`), `reasons` host;
- `runtime_implemented`: `true` solo quando il runtime Deception
  high-interaction è abilitato, configurato e host-ready; KVM-ready da solo
  non lo attiva e non abilita Analysis;
- `checks`: `hypervisor_kvm`/`hypervisor_vm`, `memory`, `disk`;
- `limits`: `max_concurrent_vms=1`, `vm_timeout_seconds=300`,
  `vm_ttl_seconds=900`;
- `profiles.high_interaction`: `status`/`reason`, `enabled`, `configured`;
  `profiles.dynamic_analysis`: `status`/`reason` dal runtime QEMU/KVM (Parte A);
  `runtime_implemented` top-level riflette il runtime QEMU/KVM;
- `deception_vm`: dettaglio del profilo Deception con check side-effect-free
  (`qemu_system`, `qemu_img`, `base_image` + virtual size, `seed_iso`,
  `work_dir`, `bind_host`, `guest_port`, `memory_limit`, `cpu_limit`,
  `ttl_limit`), `network_policy`, `telemetry`, `limits`;
- `provisioning` ed `egress_policy`: quando Deception è pronto descrivono
  policy implementata e prova live; altrimenti restano
  `not implemented`/`not verified`.

`GET /api/v1/ops/analysis-capabilities` legge lo stesso preflight:
`managed_vm_profiles.profiles.dynamic_analysis` è `available` solo se il runtime
QEMU/KVM e il golden manifest sono verificati; l'engine `detonation` resta
rifiutato (400) senza runtime/golden valido e non c'è fallback in-process.
Anche con il runtime Deception abilitato e disponibile, Deception non abilita
Analysis: `test_deception_vm.py::test_deception_vm_does_not_unlock_analysis_dynamic_profile`
verifica che Analysis non venga sbloccata dal solo profilo Deception. La UI
Analysis mostra lo stato del proprio profilo e il motivo; nessuno dei due
runtime dichiara disponibilità non verificate.

## Evidenza live 2026-12-30 (WSL Ubuntu, root)

Ambiente: WSL Ubuntu, QEMU `8.2.2` (`/usr/bin/qemu-system-x86_64`,
`/usr/bin/qemu-img`), `/dev/kvm` accessibile via `wsl -u root`, RAM
disponibile ~8.4 GiB, disco libero ~898 GiB; immagine Debian 12
genericcloud qcow2 332 MiB (3 GiB virtuali) scaricata e verificata
SHA512SUMS; seed cloud-init NoCloud con utente decoy `kraken` e chiave SSH
usa-e-getta; rootfs/VM e venv in directory temporanea rimossa al termine.

Comando/exit: script di prova disposable eseguito in WSL con
`PYTHONPATH=services/kraken`, **27 check PASS, 0 FAIL, exit 0**. Sintesi:

- preflight: host ready (KVM R/W, memoria 8403 MiB, disco 898266 MiB),
  `high_interaction=available`, `runtime_implemented=true`,
  `dynamic_analysis=not available` con motivo esplicito in questa prova storica;
- avvio VM disposable: `vm-a39a...`, QEMU KVM, hostfwd
  `127.0.0.1:46925 -> guest:22`; boot reale e SSH host→guest riuscito;
  seconda start concorrente rifiutata `409`;
- guest reale: `uname` Linux, mount solo `ext4`/tmpfs/vfat, nessun 9p/
  virtiofs/host share; listener HTTP di controllo attivo su host
  (`127.0.0.1:<port>` verificato 200);
- egress negativo dalla guest: `10.0.2.2:<port>` (host alias) bloccato
  (`rc=1`), Internet `1.1.1.1:80` bloccato (`rc=1`), IP host WSL
  `172.30.53.14:<port>` bloccato (`rc=1`), DNS `example.com` fallito
  (`rc=2`);
- telemetria seriale one-way: marker `KRAKEN_SSH_SERIAL_MARKER` letto dal
  serial log (58119 byte) via `get_serial`, senza guest agent;
- reset: marker creato nella guest assente dopo reset, `generation=2`,
  nuova porta `47107`, nuovo boot pulito; disco overlay precedente rimosso;
- stop: `clean=true`, directory workspace rimossa, nessun processo
  `qemu-system-x86_64` residuo; immagine base invariata (SHA256
  `bb108e06add4bcab69b0a4d2129d5cdb9024c51a996d9b8c0ff83993e07db3cb` prima
  e dopo);
- TTL: seconda VM avviata con `ttl_seconds=10`, dopo 13 s `active=false`,
  `last_stop_reason=ttl_expired`, directory rimossa, nessun residuo.

Provisioning script: eseguito in WSL due volte sulla stessa output-dir; il
primo run ha scaricato l'immagine con verifica SHA512SUMS e creato seed/env,
il secondo ha riusato immagine e chiave e rigenerato seed/env; directory di
prova rimossa dopo il test. I file di prova e il log locale non sono
versionati.

## Evidenza live desktop RDP e confini 2026-12-30

Le prove sono state eseguite sul branch `5.0/par-kraken-deception` in WSL
Ubuntu/KVM (root per `/dev/kvm`), con stack Docker condiviso lasciato
intatto. Dettagli e output completi:
`docs/benchmarks/5.0/kraken-deception-security.md` e raw JSON in
`docs/benchmarks/5.0/raw/`.

- **Desktop RDP** (`scripts/k3_vm_desktop_live_probe.py`): immagine desktop
  Debian 12 XFCE + xrdp in `/var/lib/kraken-desktop-prov/desktop-rdp-base.qcow2`
  (circa 2,1 GiB, base cloud ~333 MiB), provisioning `--desktop-rdp
  --rebuild-desktop` exit 0; VM 2 vCPU/2048 MiB, `restrict=on`, hostfwd
  `127.0.0.1:<ephemeral>→22` e `→3389`, listening binding `0100007F`;
  SSH banner `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`; X.224 Connection
  Confirm valido; password errata → xrdp `login failed for user kraken`,
  nessuna sessione (`COUNT=0`, `XFCE=0`); password decoy corretta → sessione
  RDP completa restata connessa 9 s, `sesman` `Session started successfully`,
  `xfce4-session` e `Xorg :10` attivi; marker seriale
  `KRAKEN_VM_SERIAL_READY` e prompt di login nel serial log; QEMU RSS
  ~0,95 GiB; stop `{stopped: true, clean: true}`, state rimosso. Nota: il
  solo `+auth-only` di FreeRDP restituisce rc 0 anche con password errata su
  xrdp, quindi la prova discriminante usa la sessione completa e lo stato
  guest.
- **Confini VM** (`scripts/k3_vm_boundary_probe.py`, `ok=true`): cmdline
  QEMU con `restrict=on`, hostfwd solo `127.0.0.1` (22 e 3389), niente
  `virtfs`/9p/virtiofs/`guestfwd`/canali TCP di controllo/SPICE/virtio-serial,
  serial su file; guest senza default gateway, `/etc/resolv.conf` solo
  `search .`; TCP verso metadata `169.254.169.254`, TEST-NET
  `192.0.2.1`/`198.51.100.1`/`203.0.113.53`, `10.0.2.2`/`10.0.2.3`, pivot
  host `2375/5432/6379/8000` e canary WSL tutti falliti; DNS
  `example.invalid`/`example.com`/`host.docker.internal` falliti; canary hit
  0; mount guest solo standard (nessuna 9p/virtiofs/host share), nessun
  virtio-port, nessun binario/processo `qemu-ga`; stop pulito e state
  rimosso.
- **Confini container** (`scripts/k3_security_container_probe.py`,
  `ok=true`): container con rete `internal`, `--cap-drop ALL`,
  `--security-opt no-new-privileges:true`, `--read-only`, tmpfs `/tmp`, uid
  1000, `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`, niente mount di
  `docker.sock`, nessuna porta pubblicata, mount sorgente read-only; canary
  host/gateway/LAN 0 hit; TCP metadata/TEST-NET e DNS invalido falliti
  (il resolver embedded Docker `127.0.0.11` risponde solo per nomi interni,
  i nomi invalidi falliscono); cleanup pulito e stack condiviso 20→20
  invariato.
- **Protocolli** (`scripts/k3_protocols_live_probe.py`, `ok=true`): 9
  sensori `listening`, SMTP/MySQL/Redis rispondono e generano 3 eventi
  ingeriti con credenziali redatte; cleanup pulito e stack 20→20.

## Evidenza live 2026-12-31 (hardware camouflage, desktop, confini, UI)

Branch `5.0/par-kraken-deception`, WSL2/KVM (QEMU 8.2.2), stack condiviso
lasciato intatto. Dettagli completi e raw in
`docs/benchmarks/5.0/kraken-deception-security.md` (§8) e
`docs/benchmarks/5.0/raw/`.

- **Immagine desktop**: builder corretto per usare il kernel Debian standard
  (build corrente `6.1.0-61-amd64`; il kernel cloud non ha AHCI né `e1000e`);
  `virtio-net-pci` solo durante il build, `fontconfig-config` prima del hook
  plymouth, `--force-confold` per `startwm.sh`, rimozione
  `earlyprintk`/`console=ttyS0`, cloud-init rimosso/disabilitato. Rimossi
  anche i residui di build: `/lib/modules/*cloud*`, `/var/log/apt-install.log`,
  cache apt. Immagine 64 GiB virtuali (~3,1 GiB effettivi); `/boot` solo kernel
  standard; `ahci.ko` ed `e1000e.ko` presenti; guest verificato con
  `cloud-modules=absent` e `apt-install-log=absent`.
- **Desktop live** (`k3_vm_desktop_live_probe.py --rdp-user jmorris`):
  exit 0, `ok=true`; raw `raw/kraken-desktop-live-2026-12-31.json`.
  Hostfwd solo `127.0.0.1` (22 e 3389), `restrict=on`; SSH banner
  `OpenSSH_9.2p1 Debian-2+deb12u10`; X.224 valido; password RDP errata senza
  sessione (`COUNT=0`, `XFCE=0`, `login failed for user`); auth-only decoy
  `rc=0`; sessione completa 9 s con `Session started successfully`,
  `xfce4-session` e `Xorg :10`; stop `{stopped: true, clean: true}`.
- **Hardware visto dalla guest**: DMI Dell OptiPlex 7090 / BIOS AMI F4a,
  disco `sda Samsung SSD 870 EVO 500GB` SATA, NIC `enp0s1` e1000e MAC
  `3c:52:82:1a:4f:c7`, PCI `8086:10d3`/`1002:5046`/`8086:2922`, CPU
  `Intel(R) Core(TM) i7-11700 CPU @ 2.40GHz` con flag `hypervisor` assente,
  cmdline senza `ttyS0`, kernel `6.1.0-61-amd64`, cloud-init disabilitato,
  `cloud-modules=absent`, `apt-install-log=absent`, utente `jmorris` uid 1000;
  tutti gli 11 check `hardware_camouflage=true`. Limiti: il brand CPU è
  mascherato via QEMU `model-id`, ma feature flag CPU, ACPI/timing/KVM clock
  restano side channel; niente Internet per design e immagine Debian 12, non
  Windows.
- **Confini VM estesi** (`k3_vm_boundary_probe.py --guest-user jmorris`):
  exit 0, `ok=true`; raw `raw/kraken-security-vm-2026-12-31.json`; nessuna
  default route/DNS, egress host/LAN/Internet/metadata fallito, canary 0,
  nessuna share/9p/virtiofs/guest agent; EICAR inerte 68 byte SHA256
  `275a021bbf…` e marker `KRAKEN_GUEST_EXEC_OK_20261231` eseguiti e rimossi;
  stop pulito.
- **Confini container** (`k3_security_container_probe.py`): exit 0,
  `ok=true`; raw `raw/kraken-security-container-2026-12-31.json`; cleanup
  pulito, stack 20→20.
- **UI/vista attaccante**: nuovo endpoint `GET /api/v1/events/attacker-view`
  e pannello standalone `attacker-view-panel` (9 profili sensori, MITRE,
  sequenza recon); smoke Edge reale `k5_browser_smoke.py` exit 0,
  **11/11 check verdi**, 0 errori console/pagina, cleanup pulito; raw
  `raw/k5-browser-smoke-2026-12-31.json`, screenshot osservato
  `raw/ui-2026-12-31/dashboard_attacker_view.png`. Frontend `Kraken.tsx`
  aggiornato: `tsc --noEmit` e `npm run build` exit 0; E2E browser Edge
  `frontend/scripts/kraken-attacker-view-e2e.cjs` su Vite dev isolato con API
  mockate: **exit 0, 14/14 check verdi** (9 profili, MITRE `T1595`/`T1033`,
  0 errori); screenshot osservato
  `raw/ui-2026-12-31/frontend_kraken_attacker_view.png`, raw
  `raw/kraken-frontend-attacker-view-2026-12-31.json`. Limite: E2E con API
  mockate, non contro stack Aegis/Brain reale né con SSO.
- **Test**: pytest mirato 8 file (attacker view, K3 actions/camouflage,
  deception VM, sensori SMTP/Redis/shell, compose exposure, vm preflight)
  → **46 passed, exit 0** (rieseguito dopo hardening); `ruff check` pulito
  exit 0; `py_compile` builder/probe exit 0; `git diff --check` exit 0
  (warning CRLF attesi).

## Evidenza hardening 2026-12-31 (rete decoy, ACPI, serial ring buffer)

Sessione dedicata ad affidabilità e camuffamento su WSL2/KVM locale (QEMU
8.2.2, immagine desktop Debian 12 2 vCPU/2048 MiB nei probe; provisioning
3072 MiB), senza toccare lo stack condiviso `aegis-w3`/`aegis-gate` né la VM
condivisa `aegis-gate-rc3`.

- **Builder desktop**: finalizer detached
  `/usr/local/sbin/kraken-image-finalize.sh` avviato via `systemd-run`;
  aspetta cloud-final, purga cloud-init, rimuove log/apt e netplan, scrive
  `/etc/hosts`, `/etc/resolv.conf` e `10-decoy-estate.network`, scrive il
  marker seriale e spegne la VM di build. Rebuild WSL exit 0 (marker
  `WORKSTATION_IMAGE_READY`).
- **Rete decoy**: profilo systemd-networkd statico
  `10-decoy-estate.network` (`10.20.30.52/24`, gateway `10.20.30.1`, DNS
  `10.20.30.10`, `Domains=acme.local`, IPv6/RA disattivati); `/etc/resolv.conf`
  è un file regolare (`search acme.local`, `nameserver 10.20.30.10`) e il
  netplan di cloud-init non è presente. La default route esiste per
  realismo, ma QEMU `restrict=on` blocca ogni egress host/LAN/Internet e il
  resolver decoy non risolve nomi reali.
- **Probe desktop** (`k3_vm_desktop_live_probe.py`, raw
  `raw/kraken-desktop-live-hardening-2026-12-31.json`): exit 0, `ok=true`,
  `hardware_camouflage` **16/16** (DMI, ACPI, disco SATA, NIC, CPU, rete
  estate, hostname, resolv, cloud-init purged, log assenti); ACPI
  `oem_id=DELL`, `oem_table_id=OPTIPLEX`, `bochs_tables=0`,
  `bxpc_creator_tables=6`; serial ring buffer 256 KiB con 119 byte di boot,
  nessun console cloud/cidata; SSH OpenSSH, X.224, password errata rifiutata,
  sessione RDP/XFCE reale, stop pulito.
- **Probe confini** (`k3_vm_boundary_probe.py`, raw
  `raw/kraken-security-vm-hardening-2026-12-31.json`): exit 0, `ok=true`;
  `guest_estate_network=true` (`default_gateway=10.20.30.1`, route
  `10.20.30.0/24`, resolv `search acme.local`/`nameserver 10.20.30.10`);
  egress host/LAN/Internet/metadata fallito, DNS reale non risolve, nessuna
  share/9p/virtiofs/guest agent, canary 0, EICAR inerte rimosso, `restrict=on`,
  hostfwd solo loopback, serial ringbuf, nessun canale controllo/SPICE, stop
  pulito.
- **Affidabilità honeypot**: sensori con retry/telemetry rinforzata, runner
  con supervisione restart, shell con comandi recon aggiuntivi, healthcheck
  locale nel compose; copertura nei test unitari aggiornati.
- **Check**: `pytest` sui 7 file modificati **72 passed, exit 0**; `ruff check`
  sui file Python modificati → `All checks passed!`, exit 0; `py_compile`
  builder/probe → exit 0. Cleanup WSL: rimossi directory provisioning
  disposable, venv e log temporanei; nessun QEMU residuo nostro.
- **Limiti**: `BXPC` creator ID resta nelle 6 tabelle ACPI generate (QEMU
  8.2.2 non lo espone); DMI type 17 (RAM) resta generico; feature flag CPU e
  side channel timing/KVM restano osservabili; niente Internet per design;
  Debian 12 non è Windows; nessun test anti-sandbox commerciale, escape o
  stress.

## Evidenza live 2027-01-01 (probe WSL/KVM: flag QEMU, serial, correlazione candidata)

Probe disposable `services/kraken/scripts/kvm_vm_disposable_probe.py` eseguito
in WSL Ubuntu come root (QEMU 8.2.2, `/dev/kvm` presente) sulla base locale
Ubuntu 24.04 `/root/vm/ubuntu-clean.qcow2` (SHA256
`14e3df1bf0f968b9f504de8a9baa993db31af828654d512a10d4bdbe5be459e8`), **exit
0, 9/9 check**. Usa il `manager` globale di `deception_vm` e stub per
`app.core.config`/`psutil` (WSL non ha le dipendenze Python dell'app), quindi
prova il modulo reale con QEMU vivo ma non l'endpoint HTTP.

- preflight disponibile; `public_instance` senza `base_image`/path host;
- flag QEMU live: `-no-user-config` presente, più `-nodefaults`, `-sandbox
  on,obsolete=deny,spawn=deny`, `restrict=on`, hostfwd loopback;
- telemetria serial: tail letto dal ring buffer QMP (nessun guest agent);
- correlazione sessione↔VM: `candidate` con `sensor_port`/`guest_port` 3389,
  `confidence="candidate"`, `match_basis=["time_window_overlap",
  "guest_port_match"]`, serial allegato; porta errata →
  `time_window_only` e serial non allegato; sessione fuori finestra →
  `not_correlated`;
- redazione console: ANSI rimossi e segreti mascherati;
- stop: istanza e stato rimossi; cleanup: 0 processi QEMU `kraken-vm-`, 0
  workdir temporanei, SHA256 base invariato;
- raw: `docs/benchmarks/5.0/raw/kraken-kvm-vm-probe-2027-01-01.json`.
- limite: base Ubuntu locale, non l'immagine Debian desktop ufficiale; niente
  prova di escape/CVE/fuzzing né VM Windows.

## Test automatici

- `tests/unit/test_deception_vm.py`: policy comando QEMU (KVM, loopback,
  `restrict=on`, nessun host share/guest agent), preflight enabled/disabled/
  base mancante/bind/limiti/disk limit, lifecycle start/conflitto/reset/stop/
  cleanup/immutabilità base, TTL expiry, TTL non valido/disabilitato/404
  serial, RBAC e audit API, serial admin-only, lockout Analysis.
- `tests/unit/test_vm_preflight_k3b.py`: preflight read-only, Windows/Linux
  senza KVM/KVM non leggibile/RAM insufficiente/KVM-ready disabilitato,
  nessuna creazione `DATA_DIR`, endpoint auth/contratto.
-   `tests/unit/test_k3_actions_camouflage.py`: API azioni attaccante
  (redazione comandi, credenziali sicure, conteggi), overview camouflage con
  9 sensori e note oneste, pannelli UI standalone; `tests/unit/test_attacker_view.py`:
  profili 9 sensori, interpretazione MITRE e build vista attaccante;
  `tests/unit/test_smtp_sensor.py`:
  dialogo SMTP e redazione; `tests/unit/test_compose_exposure.py`: harden
  compose `kraken_sensors` (`cap_drop: ALL`, `no-new-privileges`, limiti);
  `tests/unit/test_deception_vm.py`: extra ports e forwards loopback. Suite
  mirata 2026-12-30: **39 passed, exit 0**; `ruff check` sui file modificati
  `All checks passed!` exit 0; smoke browser Edge/PW **10/10 check verdi,
  exit 0** (artefatti in `docs/benchmarks/5.0/raw/ui-2026-12-30/`).
  Aggiornamento 2026-12-31: 46 passed exit 0 su 8 file mirati, smoke
  **11/11** con pannello Attacker View, E2E frontend **14/14** con API
  mockate, artefatti in `docs/benchmarks/5.0/raw/ui-2026-12-31/`.
  Sessione hardening 2026-12-31: 7 file di test modificati/aggiunti
  (`test_desktop_builder.py`, `test_deception_vm.py`,
  `test_sensor_telemetry_k3.py`, `test_runner_health.py`, `test_shell.py`,
  `test_compose_exposure.py`, `test_deception_evidence.py`) → **72 passed,
  exit 0**; `ruff check` e `py_compile` exit 0.
- `tests/unit/test_analysis_engines.py`: lockout dei profili Analysis e
  nessun fallback in-process.
- Test unitari Windows (Python 3.15.2): suite mirata
    Deception/preflight/Analysis/RBAC/UI/broker/proxy/docker **196 passed,
exit 0**; suite mirata estesa (K3, security, compose exposure, activation
  honesty, health broker) **294 passed, exit 0**; `ruff check app tests` e
  script modificati puliti exit 0; `check_compose_limits.py` e
  `check_compose_overlays.py` PASS exit 0; `tests/unit/test_source_ip_linux.py` e
  `tests/unit/test_smb_engine.py` eseguiti in WSL Linux (con `--noconftest`
  perché il venv leggero non aveva SQLAlchemy) **2 passed, exit 0**.

## Limiti e handoff

- **Analysis `dynamic_analysis`**: implementato nella corsia
  `5.0/par-kraken-analysis` con runtime QEMU/KVM separato (Parte A), unito nel
  branch frontend; il runtime Deception non lo abilita. Restano aperti guest
  Windows, escape/stress su host fisico e review indipendente.
- **Isolamento**: due prove live 2026-12-30 (container disposable e guest
  VM) confermano egress host/LAN/Internet/metadata/DNS bloccato, nessuna
  condivisione host, nessun guest agent e hostfwd solo loopback; il compose
  `kraken_sensors` dichiara `cap_drop: ALL` e `no-new-privileges`. Non
  eseguiti: test di escape del hypervisor/CVE/fuzzing, stress
  CPU/RAM/disk/PIDs, contatori firewall/tcpdump, audit di sicurezza
  indipendente; nessun claim di containment production assoluto. Container
  isolation non è VM isolation.
- **Telemetria**: serial console one-way su ring buffer QMP 256 KiB + stato
  QMP. Il runtime non cattura comandi/keystroke arbitrari della sessione decoy
  se la guest non è strumentata; per RDP/Windows o logging sessione avanzato
  serve instrumentare l'immagine/seed dell'operatore. Nessun guest agent o
  canale di comando.
- **Guest**: la base Debian genericcloud di prova espone SSH (porta 22); la
  base desktop Linux XFCE/xrdp viene costruita dallo script e provata live
  con sessione RDP reale (password errata rifiutata, sessione XFCE attiva).
  Dal 2026-12-31 il desktop usa il kernel standard Debian, hardware camuffato
  (DMI/Dell OptiPlex 7090, ACPI OEM DELL/OPTIPLEX, DMI type 4 Intel i7-11700,
  SATA SanDisk SD8SBAT-064G-1122, e1000e, ati-vga, CPU brand i7-11700, CPUID
  hypervisor nascosto), rete decoy `10.20.30.0/24` e cloud-init/ residui
  cloud rimossi (pacchetto purgato, `/etc/cloud` e `/var/lib/cloud` assenti);
  il camouflage non è indistinguibilità anti-VM completa (feature flag CPU,
  ACPI/timing, egress bloccato, Debian non Windows).
  Non è inclusa alcuna immagine Windows preconfezionata: per Windows servono
  media/licenza operatore, seed/credenziali decoy e relativa prova live. Il
  container RDP resta banner-only e non è una VM.
- **Host**: supportato e provato solo Linux/KVM (WSL Ubuntu, QEMU 8.2.2) con
  accesso R/W a `/dev/kvm`; Windows non è host VM. In WSL l'utente normale
  `ilysm` non è nel gruppo `kvm`, quindi la prova è stata eseguita come root;
  il servizio Kraken deve girare con permessi KVM o gruppo `kvm`. Non sono
  stati provati altri hypervisor/distro o Docker con `--device /dev/kvm`.
- **Benchmark**: misurato il 2026-12-30 overhead idle/on-demand e TTL della
  base SSH (la base desktop XFCE/xrdp non è inclusa nel benchmark; nella
  prova live il processo QEMU con desktop ha RSS ~0,95 GiB) con
  `scripts/benchmark_deception_vm.py` (22/22 check PASS, exit 0; dettagli in
  `docs/benchmarks/5.0/kraken-deception-vm.md`): start API ~0,14–0,21 s,
  start-to-SSH-banner ~8,7–9,2 s, reset-to-banner ~7,8–8,3 s, stop API
  ~0,07–0,09 s, RSS idle ~384–399 MiB, CPU idle ~0,5–0,75% di un core su
  WSL2/KVM con 1 vCPU/1024 MiB; TTL 10 s fermato in 10,165 s. Restano non
  misurati overhead host completo (kernel/page cache/I/O/rete), stress
  multi-configurazione e throughput.
- **K4b cyber-range** multi-host è fuori dalla GA e non viene sviluppato;
  **K7 HA/Kubernetes** richiede nodi indipendenti e resta fuori da questa
  lane. Il backend native Lab è rimosso (`docs/KRAKEN_LAB.md`).

## Storico (superato dall'implementazione 2026-12-30)

- 2026-12-26/29: preflight read-only, `runtime_implemented=false`, entrambi i
  profili `not available` con fallback `none`; test KVM-ready simulato e
  lockout Analysis (`test_analysis_engines.py`); handoff provider CAPE/Analysis.
- 2026-12-30 (mattina): rimossi backend native Lab e UI Lab; corretti
  preflight `/dev/kvm` access check, tmpfs `/home/sandbox` nel broker (ora
  catturabile) e prova RDP live container; KVM WSL trovato accessibile solo
  via root, runtime VM ancora non implementato.
- 2026-12-30 (pomeriggio): implementato il runtime Deception high-interaction
  descritto sopra e registrata la prova live 27/27. Le sezioni storiche che
  indicavano `runtime_implemented=false`/gate BLOCKED per assenza di runtime
  Deception sono superate; restano validi i limiti del runtime QEMU/KVM (Parte A), escape/benchmark
  e le condition di review sopra.
