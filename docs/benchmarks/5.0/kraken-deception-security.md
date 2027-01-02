# Kraken Deception — protocolli, desktop RDP e confini (2026-12-30, agg. 2026-12-31)

Data: 2026-12-30; aggiornamento 2026-12-31 (sezione 8). Branch: `5.0/par-kraken-deception` (worktree
`aegis-wt-kraken-deception`). Prove locali/disposable su host Windows + Docker
Desktop e WSL2 Ubuntu/KVM; nessun target esterno, stack condiviso
`aegis-w3`/`aegis-gate` invariato (20 container prima/dopo). Questa sintesi
accompagna le evidenze raw; non è una security review indipendente e non
chiude la GA.

## Evidenze raw

| Evidenza | Esito | Area |
|---|---|---|
| `raw/kraken-protocols-live-2026-12-30.json` | `ok=true`, exit 0 | SMTP/MySQL/Redis + 9 sensori in Compose disposable |
| `raw/kraken-vm-desktop-live-2026-12-30.json` | `ok=true`, exit 0 | VM desktop Debian 12 XFCE/xrdp, sessione RDP reale |
| `raw/kraken-security-vm-2026-12-30.json` | `ok=true`, exit 0 | confini guest/QEMU, egress, share, guest agent |
| `raw/kraken-security-container-2026-12-30.json` | `ok=true`, exit 0 | confini container sensor e canary |
| `raw/k5-browser-smoke-2026-12-30.log` | exit 0, 10/10 check | smoke browser Edge standalone + UI azioni/camouflage |
| `raw/ui-2026-12-30/*.png` | osservati | screenshot standalone e frontend Kraken (API mockata) |
| `raw/kraken-desktop-live-2026-12-31.json` | `ok=true`, exit 0 | VM desktop `ws-fin-014` su kernel standard, hardware camouflage, sessione RDP |
| `raw/kraken-desktop-live-hardening-2026-12-31.json` | `ok=true`, exit 0 | VM desktop hardening: camouflage 16/16, rete decoy statica, ACPI DELL/OPTIPLEX, serial ringbuf 256 KiB, RDP/XFCE, stop clean |
| `raw/kraken-security-vm-hardening-2026-12-31.json` | `ok=true`, exit 0 | confini VM con rete decoy statica: default gateway morto, egress/DNS/share bloccati, canary 0, EICAR inerte rimosso, ringbuf, stop clean |
| `raw/kraken-security-vm-2026-12-31.json` | `ok=true`, exit 0 | confini guest/QEMU estesi, DMI, cloud-init disabled, EICAR inerte, canary |
| `raw/kraken-security-container-2026-12-31.json` | `ok=true`, exit 0 | confini container sensor, cleanup pulito, stack 20→20 |
| `raw/k5-browser-smoke-2026-12-31.json`, `raw/ui-2026-12-31/*.png` | exit 0, 11/11 check | smoke Edge standalone con pannello Attacker View |
| `raw/kraken-frontend-attacker-view-2026-12-31.json`, `raw/ui-2026-12-31/frontend_kraken_attacker_view.png` | exit 0, 14/14 check | E2E Edge del pannello Attacker View frontend su Vite dev isolato con API mock; screenshot osservato |

## 1. Protocolli SMTP, MySQL, Redis

- Nuovi sensori emulati: `services/kraken/honeypot/sensors/smtp_sensor.py`,
  `mysql_sensor.py`, `redis_sensor.py`; profilo `enterprise-decoy` con 9
  sensori su porte > 1024: FTP 2121 (pasv 31100–31109), Telnet 2323, SSH
  2222, HTTP 8080, SMTP 2525, MySQL 3306, Redis 6379, SMB 4445, RDP 33890.
- Prova live (`services/kraken/scripts/k3_protocols_live_probe.py` su stack
  disposable): `api` e `sensors` avviati, `sensor_ports.ready=true`, 9/9
  sensori `listening`; probe SMTP (banner `220 mail.acme.local ESMTP Postfix
  (Ubuntu)` + AUTH/MAIL/RCPT/DATA), MySQL (handshake 4.1 + COM_QUERY/result
  set decoy), Redis (RESP2 PING/AUTH/INFO/CONFIG decoy) tutti `ok=true`;
  `event_count=3` con sensori `mysql`, `redis`, `smtp`, credenziali
  `password_hash_present` senza password in chiaro. Cleanup
  `leftovers` vuoto, `clean=true`, stack 20→20.
- Limite: dialogo emulato deterministico; nessuna consegna mail, nessuna
  esecuzione SQL/Redis e nessun relay/replica di rete. I sensori container
  non sono VM.

## 2. Desktop RDP high-interaction (VM KVM)

- Builder `services/kraken/scripts/build_deception_desktop_image.py`: base
  Debian 12 con XFCE + xrdp; fix `usermod -aG ssl-cert xrdp` e verifica
  `runuser -u xrdp -- test -r /etc/xrdp/key.pem` perché `key.pem` è symlink a
  `/etc/ssl/private/ssl-cert-snakeoil.key` (senza fix: xrdp falliva con
  `Permission denied` e passava a RDP security con `MAC checksum error`).
- Provisioning in WSL: `provision_deception_vm.py --desktop-rdp
  --rebuild-desktop` exit 0; immagine in
  `/var/lib/kraken-desktop-prov/desktop-rdp-base.qcow2` (~2,1 GiB, base cloud
  ~333 MiB), seed/env dedicati; `DECEPTION_VM_EXTRA_PORTS=3389`.
- Prova live `scripts/k3_vm_desktop_live_probe.py` (2 vCPU/2048 MiB, root
  WSL per `/dev/kvm`): `restrict=on`; hostfwd solo `127.0.0.1` verso 22 e
  3389 (porte effimere 44857 e 53253 nel run); binding host `0100007F`;
  banner SSH `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`; X.224 Connection
  Confirm valido; password errata → xrdp `login failed for user kraken`,
  `COUNT=0`, `XFCE=0`; password decoy corretta → sessione RDP completa
  restata connessa 9 s, `sesman` `Session started successfully`,
  `xfce4-session` e `Xorg :10` attivi; marker seriale
  `KRAKEN_VM_SERIAL_READY` e prompt di login; QEMU RSS ~0,95 GiB; stop
  `{stopped: true, clean: true}`, state rimosso. Nota: `+auth-only` di
  FreeRDP restituisce rc 0 anche con password errata su xrdp, quindi non è
  discriminativo; la prova usa sessione completa + stato guest.
- Limite: niente immagine Windows preconfezionata (servono media/licenza
  operatore); il desktop non è coperto dal benchmark overhead formale (base
  SSH 22/22 check in `kraken-deception-vm.md`); nessuna cattura comandi/
  keystroke dentro la sessione RDP; nessun test escape/CVE/stress.

## 3. Confini VM (guest → host/LAN/Internet/metadata/DNS)

Prova `scripts/k3_vm_boundary_probe.py` (`ok=true`, exit 0):

- QEMU: `restrict=on`; `hostfwd` solo `127.0.0.1` (22, 3389); nessun
  `virtfs`/9p/virtiofs/`guestfwd`/canali TCP controllo/SPICE/virtio-serial;
  serial su file.
- Guest: nessuna default route (`default_gateway=None`), `/etc/resolv.conf`
  solo `search .`; TCP verso metadata `169.254.169.254`, TEST-NET
  `192.0.2.1`/`198.51.100.1`/`203.0.113.53`, `10.0.2.2`, `10.0.2.3`, pivot
  host `10.0.2.2:2375/5432/6379/8000` e canary WSL tutti falliti; DNS
  `example.invalid`, `example.com`, `host.docker.internal` falliti; canary
  hit 0.
- Guest mount solo standard (`sysfs`, `proc`, `ext4` su `/dev/vda1`, tmpfs,
  ecc.), nessuna 9p/virtiofs/host share; nessun `/dev/virtio-ports`, nessun
  `/run/qemu-ga`/`/dev/vport*`, nessun processo `qemu-ga`; stop pulito,
  state rimosso.
- Limite: `/dev/vdb` è il seed cloud-init read-only (chiave pubblica SSH
  decoy, non segreto host); egress verificato con socket/probe locali, non
  con contatori firewall/tcpdump; nessun test di escape hypervisor.

## 4. Confini container sensor

Prova `scripts/k3_security_container_probe.py` (`ok=true`, exit 0) su stack
disposable con rete `internal`, immagine sensor, root read-only, tmpfs `/tmp`,
`--cap-drop ALL`, `--security-opt no-new-privileges:true`:

- container: uid 1000, `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`, niente mount
  `docker.sock`, nessuna porta pubblicata, mount sorgente read-only
  (`/app:ro` usato dalla probe), nessun volume host scrivibile;
- canary host/gateway/LAN 0 hit; TCP metadata/TEST-NET falliti; DNS
  `example.invalid` e `host.docker.internal` falliti (`gaierror`); il resolver
  embedded Docker `127.0.0.11` risponde per nomi interni ma non risolve
  l'esterno; cleanup pulito, stack 20→20;
- `services/kraken/docker-compose.yml` servizio `kraken_sensors`: aggiunti
  `cap_drop: ALL`, `security_opt: no-new-privileges:true`, `mem_limit`,
  `cpus`, `pids_limit`; test `test_kraken_sensors_drop_capabilities_and_have_limits`.
- Limite: container isolation ≠ VM isolation; la prova usa un container
  disposable equivalente con override di sicurezza, non certifica ogni
  profilo runtime; nessun test escape/kernel/Docker daemon.

## 5. UI e smoke

- `app/static/js/dashboard.js`: aggiunti pannello Attacker Actions (Chart.js
  bar per sensore + tabella azioni recenti, comandi redatti e credenziali
  sicure), Consumption (VM/sensori live) e Camouflage & Recognizability
  (9 classi sensori, nota onesta, RDP container banner-only). Corretto un bug
  visuale trovato dagli screenshot: `destroyCharts()` distruggeva
  `actionsChart` creato da `loadAttackerActions()`, lasciando il canvas vuoto
  in caso di refresh stats successivo; ora il chart azioni è gestito solo dal
  proprio loader.
- `frontend/src/components/pages/Kraken.tsx`: aggiunti pannello
  `kraken-activity-panel` (Recharts azioni per sensore da eventi ingeriti +
  lista azioni recenti) e `kraken-camouflage-panel` (classi 9 sensori, nota
  onesta, consumo statico; i dati operativi restano nella console Kraken).
- Smoke `services/kraken/scripts/k5_browser_smoke.py` (Edge headless/Playwright
  reale, stack disposable): exit 0, **10/10 check verdi**, 0 errori console/
  pagina, cleanup pulito; il controllo
  `dashboard_actions_consumption_camouflage` verifica chart vivo, azione
  `203.0.113.77` redatta, consumo VM/sensori, camouflage con SMTP/MySQL/Redis
  e RDP banner-only. Artefatti: `raw/ui-2026-12-30/dashboard_actions.png`,
  `dashboard_camouflage.png`, `dashboard.png`, `timeline.png`,
  `analysis_report.png`, `operations_sensors.png`.
- Frontend `npm run build` exit 0; verifica visiva di `Kraken.tsx` eseguita
  con Vite dev + API mockata (non stack Aegis completo) e screenshot
  `frontend_kraken_activity.png`/`frontend_kraken_camouflage.png` osservati.
  Limite: la UI frontend non è stata provata contro lo stack Aegis/Brain
  reale né con E2E suite completa; i pannelli operativi live restano nella
  console Kraken standalone (nessun proxy di dati operativi da Brain).

## 6. Check eseguiti

| Comando | Exit | Esito |
|---|---|---|
| `python scripts/k3_security_container_probe.py` | 0 | `ok=true`, cleanup pulito, stack 20→20 |
| WSL `python scripts/k3_vm_boundary_probe.py --ssh-key ...` | 0 | `ok=true`, cleanup pulito |
| WSL `python scripts/k3_vm_desktop_live_probe.py --ssh-key ...` | 0 | `ok=true`, cleanup pulito |
| `pytest tests/unit/test_compose_exposure.py tests/unit/test_k3_actions_camouflage.py tests/unit/test_deception_vm.py tests/unit/test_vm_preflight_k3b.py tests/unit/test_smtp_sensor.py -q --no-cov` | 0 | 39 passed |
| `ruff check` sui file Python modificati/nuovi | 0 | `All checks passed!` |
| `K5_SMOKE_ARTIFACT_DIR=... python scripts/k5_browser_smoke.py` | 0 | 10/10 check verdi, cleanup pulito |
| `npm run build` in `frontend/` | 0 | build TypeScript/Vite OK |

## 7. Limiti e handoff

- Analysis `dynamic_analysis` resta non implementato/bloccato; il runtime
  Deception non lo abilita.
- Non eseguiti: security review indipendente sul tree congelato, test
  escape/CVE/fuzzing QEMU o Docker, stress CPU/RAM/disco/PIDs, Windows guest
  con licenza, misure firewall/tcpdump, E2E frontend contro stack Aegis reale.
- Kraken non è dichiarato GA-ready; i gate aperti restano in
  `docs/KRAKEN_CLAIM_MATRIX.md` e `docs/PLAN_5.0/STATUS.md`.

## 8. Aggiornamento 2026-12-31 — realismo sensori, hardware camouflage, vista attaccante

Branch `5.0/par-kraken-deception`; prove locali/disposable in WSL2/KVM e
Docker Desktop; nessun target esterno; stack condiviso `aegis-w3`/`aegis-gate`
invariato (20 container prima/dopo).

### Sensori e identità

- I 9 sensori (SSH, Telnet, HTTP, FTP, SMB, RDP banner-only, SMTP, MySQL,
  Redis) usano l'identità aziendale condivisa `honeypot/identity.py`
  (dominio `acme.local`, host coerenti `srv-app01`, `intranet`, `srv-files01`,
  `srv-legacy01`, `FILESERVER01`, `ws-ops-022`, `mail`, `srv-db01`,
  `cache01`). Le risposte sono coerenti tra banner, file, database e shell
  emulata.
- Fix `redis_sensor.py`: `CONFIG GET` restituisce il valore decoy invece di
  una stringa vuota; test `test_redis_sensor.py` aggiornato e verde.
- Nessuna credenziale fissa hardcoded nei sensori; le password decoy usate
  nelle prove restano solo negli script/env temporanei e non nei documenti.

### VM desktop high-interaction e hardware camouflage

- Identità hardware condivisa in `app/services/deception_hardware.py`
  (builder + runtime): SMBIOS Dell OptiPlex 7090 / BIOS AMI F4a, disco SATA
  Samsung SSD 870 EVO 500GB, NIC Intel `e1000e` MAC `3c:52:82:1a:4f:c7`,
  VGA `ati-vga`, `-cpu host,kvm=off,-hypervisor,model-id=Intel(R) Core(TM) i7-11700 CPU @ 2.40GHz`,
  `-nodefaults`, `-sandbox on,obsolete=deny,spawn=deny`.
- Builder desktop corretto: il kernel Debian cloud non ha AHCI né `e1000e`;
  l'immagine ora installa il kernel standard Debian 12 dalla serie
  `linux-image-amd64` (build corrente `6.1.0-61-amd64`; moduli `ahci` ed
  `e1000e` presenti), usa `virtio-net-pci` solo durante il build, installa
  `fontconfig-config` prima del hook plymouth, forza `--force-confold` per
  `startwm.sh`, rimuove `earlyprintk`/`console=ttyS0` da GRUB e disabilita/
  rimuove cloud-init. Il builder rimuove anche i residui di build: moduli del
  kernel cloud non avviato (`/lib/modules/*cloud*`), `/var/log/apt-install.log`
  e cache apt. Immagine finale: 64 GiB virtuali, effettiva ~3,1 GiB, `/boot`
  solo kernel standard `6.1.0-61-amd64`, `/var/lib/cloud` assente,
  `/etc/cloud/cloud-init.disabled` presente; in guest
  `cloud-modules=absent` e `apt-install-log=absent`.
- Evidenza live `scripts/k3_vm_desktop_live_probe.py --ssh-key ... --rdp-user jmorris`:
  **exit 0, `ok=true`**; raw `raw/kraken-desktop-live-2026-12-31.json`.
  - hostfwd solo `127.0.0.1` (porta SSH effimera e porta RDP effimera), binding
    `0100007F`, `restrict=on`, nessun 9p/virtfs/virtio-serial/SPICE;
  - SSH banner `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`; X.224 Connection
    Confirm valido;
  - password RDP errata: nessuna sessione creata, `COUNT=0`, `XFCE=0`,
    `login failed for user` registrato; auth-only con password decoy `rc=0`;
    sessione completa resta connessa 9 s; guest: `Session started
    successfully`, `xfce4-session` e `Xorg :10` attivi per `jmorris`;
  - identità guest osservata: DMI `Dell Inc.` / `OptiPlex 7090` / serial
    `5F2K9L3`, BIOS `American Megatrends Inc. F4a`, disco
    `sda Samsung SSD 870 EVO 500GB S5Y2NJ0R123456 64G SATA`,
    `enp0s1=3c:52:82:1a:4f:c7`, PCI `8086:10d3` (e1000e), `1002:5046`
    (ati-vga), `8086:2922` (AHCI), CPU `Intel(R) Core(TM) i7-11700 CPU @
    2.40GHz` con flag `hypervisor` assente, cmdline `ro consoleblank=0`
    senza `ttyS0`, kernel `6.1.0-61-amd64`, `ws-fin-014`, utente `jmorris`
    uid 1000, cloud-init disabilitato, `cloud-modules=absent`,
    `apt-install-log=absent`;
  - tutti gli 11 check `hardware_camouflage` sono `true`; QEMU RSS
    `1.132.324 KiB` (~1,08 GiB); stop `{stopped: true, clean: true}`, stato
    rimosso.
- Confini VM estesi `scripts/k3_vm_boundary_probe.py --ssh-key ... --guest-user jmorris`:
  **exit 0, `ok=true`**; raw `raw/kraken-security-vm-2026-12-31.json`.
  - `restrict=on`, hostfwd solo loopback, nessuna share/9p/virtiofs, nessun
    canale TCP/SPICE/virtio-serial, serial su file;
  - guest uid 1000, nessuna default route, `/etc/resolv.conf` solo `search .`;
    DNS invalido/esterno fallito; TCP verso host/LAN/Internet/metadata e
    canary falliti; `canary_hits=[]`;
  - esecuzione inerte verificata: EICAR 68 byte con SHA256
    `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`,
    marker script `KRAKEN_GUEST_EXEC_OK_20261231`, cleanup `removed`;
  - mount guest solo standard, nessun `qemu-ga`/virtio-port;
    `guest_identity_camouflage=true`; stop `{stopped: true, clean: true}`,
    stato finale inattivo.
- Confini container rieseguiti `scripts/k3_security_container_probe.py`:
  **exit 0, `ok=true`**; raw `raw/kraken-security-container-2026-12-31.json`;
  rete internal, read-only, `cap-drop ALL`, `no-new-privileges`, uid 1000,
  `CapEff=0`, nessuna porta pubblicata, niente `docker.sock`, canary 0;
  cleanup pulito, stack condiviso 20→20.
- Limiti del camouflage (non dichiarare anti-VM perfetto): il brand CPU è
  ora coerente con l'identità DMI (`i7-11700` via QEMU `model-id`), ma feature
  flag CPU, ACPI/timing/KVM clock e tabelle QEMU restano side channel;
  assenza di Internet per design (`restrict=on`) e sistema Debian 12, non
  Windows; nessun test contro malware reale o commerciale anti-sandbox. Non
  sono stati eseguiti test di escape/CVE/fuzzing QEMU né stress
  CPU/RAM/disco.

### Vista attaccante, spiegazioni e UI

- Nuovo endpoint `GET /api/v1/events/attacker-view?limit=` (auth `data:read`,
  prima di `/{session_id}`): azioni redatte, sequenza recon, conteggi per
  tattica/tecnica, interpretazione MITRE, profili di 9 sensori con hostname,
  ruolo, perché attaccato, cosa vede l'attaccante, limiti.
- Console standalone: nuovo pannello `attacker-view-panel` con card 9 sensori,
  tabella azioni interpretate + MITRE e sequenza recon; refresh 60 s.
  Screenshot reale osservato `raw/ui-2026-12-31/dashboard_attacker_view.png`.
- Frontend `Kraken.tsx`: pannello Attacker View con gli stessi profili statici
  e regole di interpretazione; `npx tsc --noEmit` exit 0 e `npm run build`
  exit 0. Nuova E2E browser Edge `frontend/scripts/kraken-attacker-view-e2e.cjs`
  su Vite dev isolato (porta 5200) con API mockate via Playwright: **exit 0,
  14/14 check verdi**, 9 profili, MITRE `T1595`/`T1033`, 0 errori console e
  pagina; screenshot osservato
  `raw/ui-2026-12-31/frontend_kraken_attacker_view.png`, raw
  `raw/kraken-frontend-attacker-view-2026-12-31.json`. Limite: E2E con API
  mockate, non contro stack Aegis/Brain reale né con SSO; i dati operativi
  live restano nella console Kraken standalone.
- Smoke browser reale `scripts/k5_browser_smoke.py` su Kraken isolato con
  PostgreSQL/Redis disposable: **exit 0, 11/11 check verdi, 0 errori
  console/pagina, cleanup pulito**; include `dashboard_attacker_view` (host
  `srv-app01.acme.local`/`cache01.acme.local`, `Perche' lo attacca`, MITRE
  `T1033`, azione `203.0.113.77` redatta); raw
  `raw/k5-browser-smoke-2026-12-31.json`, artefatti `raw/ui-2026-12-31/`.
- Test mirati (rieseguiti dopo hardening CPU/residui): `pytest` su
  `test_attacker_view.py`, `test_k3_actions_camouflage.py`,
  `test_deception_vm.py`, `test_smtp_sensor.py`, `test_redis_sensor.py`,
  `test_shell.py`, `test_compose_exposure.py`, `test_vm_preflight_k3b.py` →
  **46 passed, exit 0**; `ruff check` sui file Python modificati →
  `All checks passed!`, exit 0; `py_compile` builder/probe → exit 0;
  `git diff --check` exit 0 (warning CRLF attesi).

### Check eseguiti 2026-12-31

| Comando | Exit | Esito |
|---|---|---|
| WSL `python scripts/k3_vm_desktop_live_probe.py ...` | 0 | `ok=true`, hardware 11/11, CPU i7-11700, kernel 6.1.0-61, residui cloud/log assenti, sessione RDP/XFCE, stop clean |
| WSL `python scripts/k3_vm_boundary_probe.py ...` | 0 | `ok=true`, kernel 6.1.0-61, no egress/DNS/share, EICAR inerte, canary 0, stop clean |
| `python scripts/k3_security_container_probe.py ...` | 0 | `ok=true`, cleanup pulito, stack 20→20 |
| `K5_SMOKE_ARTIFACT_DIR=... python scripts/k5_browser_smoke.py` | 0 | 11/11 check verdi, 0 errori, cleanup pulito |
| `node scripts/kraken-attacker-view-e2e.cjs` (Vite 5200 + API mock) | 0 | 14/14 check verdi, 0 errori console/pagina, screenshot osservato |
| `pytest ... -q --no-cov` (8 file mirati) | 0 | 46 passed |
| `ruff check` (file Python modificati) | 0 | `All checks passed!` |
| `npm run build` in `frontend/` | 0 | build TypeScript/Vite OK |
| `git diff --check` | 0 | solo warning CRLF attesi |

### Limiti e handoff 2026-12-31

- Kraken non è dichiarato GA-ready. Restano aperti i gate esterni:
  independent security review sul tree congelato, test escape/CVE/fuzzing
  QEMU o Docker, stress CPU/RAM/disco/PIDs, guest Windows con licenza,
  accesso KVM WSL non-root, E2E completa frontend contro stack Aegis/Brain
  reale con SSO/failure isolation (il pannello Attacker View è verificato
  solo con API mockate), screen reader reale, workflow CI condivisi,
  outbox Kraken→Aegis live, RPO produttivo/notifiche alert, packaging
  S3/status mount, riconciliazione Frontend, Analysis `dynamic_analysis`
  ancora non implementato/bloccato.
- Il camouflage hardware non equivale a indistinguibilità anti-VM completa:
  vedere i limiti sopra (feature flag CPU, ACPI/timing, niente Internet, Debian).
- Nessun malware reale eseguito: solo EICAR e script innocui.

## 9. Aggiornamento hardening 2026-12-31 (rete decoy, ACPI, serial ring buffer)

Sessione dedicata ad affidabilità e camuffamento dell'honeypot/VM
high-interaction, su WSL2/KVM locale (QEMU 8.2.2, 2 vCPU/2048 MiB nei probe),
senza target esterni e senza toccare `aegis-w3`/`aegis-gate` o la VM condivisa
`aegis-gate-rc3`.

- **Builder**: finalizer detached `/usr/local/sbin/kraken-image-finalize.sh`
  via `systemd-run`; aspetta cloud-final, purga cloud-init, rimuove netplan e
  log/apt, scrive `/etc/hosts`, `/etc/resolv.conf` e
  `/etc/systemd/network/10-decoy-estate.network`, scrive il marker seriale e
  spegne la VM. Rebuild WSL exit 0.
- **Rete decoy**: configurazione statica systemd-networkd
  (`10.20.30.52/24`, gateway `10.20.30.1`, DNS `10.20.30.10`, search
  `acme.local`, IPv6/RA disattivati); `/etc/resolv.conf` è un file regolare.
  La default route ora esiste per realismo, ma `restrict=on` blocca l'egress e
  il DNS reale non risolve. Il raw `kraken-security-vm-2026-12-31.json`
  precedente resta storico (immagine senza default route / `search .`).
- **Probe desktop hardening** (`raw/kraken-desktop-live-hardening-2026-12-31.json`):
  exit 0, `ok=true`, `hardware_camouflage` **16/16** (inclusi rete estate,
  resolv, cloud-init purged, log assenti); ACPI `oem_id=DELL`,
  `oem_table_id=OPTIPLEX`, `bochs_tables=0`, `bxpc_creator_tables=6`; serial
  ring buffer 256 KiB con 119 byte di boot, nessun console cloud/cidata;
  SSH OpenSSH, X.224, password errata rifiutata, sessione RDP/XFCE reale,
  stop pulito.
- **Probe confini hardening** (`raw/kraken-security-vm-hardening-2026-12-31.json`):
  exit 0, `ok=true`; `guest_estate_network=true` (`default_gateway=10.20.30.1`,
  route `10.20.30.0/24`, resolv `search acme.local`/`nameserver 10.20.30.10`);
  egress host/LAN/Internet/metadata fallito, DNS reale non risolve, nessuna
  share/9p/virtiofs/guest agent, canary 0, EICAR inerte rimosso, `restrict=on`,
  hostfwd solo loopback, `serial_is_ringbuf=true`, nessun canale
  controllo/SPICE, stop pulito.
- **Affidabilità honeypot**: retry/telemetry rinforzata nei sensori, runner con
  supervisione restart, shell con comandi recon, healthcheck locale nel
  compose; copertura nei test unitari aggiornati.

### Check eseguiti (hardening)

| Comando | Exit | Esito |
|---|---|---|
| WSL `python scripts/build_deception_desktop_image.py ... --force` | 0 | immagine desktop rebuilding OK, marker `WORKSTATION_IMAGE_READY` |
| WSL `python scripts/k3_vm_desktop_live_probe.py ... --output ...hardening...json` | 0 | `ok=true`, camouflage 16/16, rete/ACPI/resolv, serial ringbuf, RDP/XFCE, stop clean |
| WSL `python scripts/k3_vm_boundary_probe.py ... --output ...hardening...json` | 0 | `ok=true`, default gateway decoy, egress/DNS/share bloccati, canary 0, EICAR inerte rimosso, ringbuf, stop clean |
| `pytest` 7 file modificati/aggiunti (`test_desktop_builder.py`, `test_deception_vm.py`, `test_sensor_telemetry_k3.py`, `test_runner_health.py`, `test_shell.py`, `test_compose_exposure.py`, `test_deception_evidence.py`) | 0 | **72 passed** |
| `ruff check` sui file Python modificati | 0 | `All checks passed!` |
| `py_compile` builder/probe/benchmark | 0 | OK |
| Cleanup WSL | 0 | directory provisioning/venv/log rimosse; nessun QEMU nostro residuo |

### Limiti hardening

- `BXPC` creator ID resta nelle 6 tabelle ACPI generate: QEMU 8.2.2 non
  permette di sovrascriverlo; `BOCHS` come OEM ID è assente.
- DMI type 17 (RAM) resta generico; feature flag CPU e side channel
  ACPI/timing/KVM restano osservabili.
- Niente Internet per design (`restrict=on`); immagine Debian 12, non Windows;
  nessun test anti-sandbox commerciale, escape o stress.
- Kraken non è dichiarato GA-ready.
