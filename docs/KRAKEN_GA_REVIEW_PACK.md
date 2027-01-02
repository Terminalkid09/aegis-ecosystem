# Kraken — pacchetto di handoff per review GA

Data: 2027-01-01. Branch `5.0/par-kraken-deception`, worktree
`aegis-wt-kraken-deception`. Questo documento serve a un revisore
indipendente: raccoglie ciò che è stato provato, le evidenze raw, i comandi
per riprodurle e i gate ancora aperti. **Non è una security review
indipendente e non dichiara Kraken GA-ready.**

## 1. Base e perimetro della corsia Deception

Commit della corsia fino al 2026-12-31:

- `9317e1b` fix(deception): boot the decoy desktop on the standard Debian kernel
- `a11a09e` docs(kraken): record 2026-12-31 deception evidence and GA gates
- `f60b6bb` fix(deception): align the decoy CPU brand and remove cloud image residue
- `c964664` test(frontend): add Attacker View browser E2E with mocked API
- commit `docs(kraken): record anti-VM hardening, frontend E2E and GA review pack`
  che include questo pacchetto e i raw aggiornati.
- commit della sessione 2026-12-31 "dati operatore" (backend evento/telemetria
  VM, UI standalone, frontend Aegis, docs; questo pacchetto è aggiornato
  nell'ultimo commit docs della sessione).
- commit della sessione 2027-01-01: `9f966ae` backend (correlazione candidata,
  redazione ANSI, timeout sandbox), `a09bcf6` UI standalone, `3e4e78c`
  frontend Aegis, `e7cff42` probe isolamento sandbox; questo aggiornamento
  docs/raw è in un commit successivo.

Perimetro della corsia: sensori honeypot a dialogo (SSH, Telnet, HTTP, FTP,
SMB, RDP banner-only, SMTP, MySQL, Redis), VM KVM opzionale
`high_interaction` con desktop Linux XFCE/xrdp, vista attaccante e pannello
UI. Fuori perimetro: `dynamic_analysis` di Analysis (non implementato e
bloccato), sensori reali, malware reale (solo EICAR/script innocui), push,
merge, tag, deploy, stack condiviso `aegis-w3`/`aegis-gate`.

## 2. Evidenze raw collegate

Tutte in `docs/benchmarks/5.0/raw/`. Esiti misurati il 2026-12-31 e il
2027-01-01; i raw del 2026-12-30 restano per confronto storico.

| Evidenza | Esito | Cosa copre |
|---|---|---|
| `kraken-protocols-live-2026-12-30.json` | `ok=true`, exit 0 | SMTP/MySQL/Redis e 9 sensori in Compose disposable |
| `kraken-desktop-live-2026-12-31.json` | `ok=true`, exit 0 | VM desktop su kernel standard `6.1.0-61`, hardware camouflage 11/11 (CPU i7-11700, residui cloud/log assenti), SSH/X.224/RDP, sessione XFCE, stop clean |
| `kraken-security-vm-2026-12-31.json` | `ok=true`, exit 0 | `restrict=on`, loopback only, no route/DNS/egress/share/9p/qga, canary 0, EICAR inerte + marker, stop clean |
| `kraken-desktop-live-hardening-2026-12-31.json` | `ok=true`, exit 0 | hardening VM desktop: camouflage 16/16, rete decoy statica `10.20.30.0/24`, resolv `acme.local`, ACPI DELL/OPTIPLEX, serial ringbuf 256 KiB, RDP/XFCE, stop clean |
| `kraken-security-vm-hardening-2026-12-31.json` | `ok=true`, exit 0 | confini con rete decoy statica: default gateway `10.20.30.1` morto sotto `restrict=on`, egress/DNS/share bloccati, canary 0, EICAR inerte rimosso, `serial_is_ringbuf=true`, stop clean |
| `kraken-security-container-2026-12-31.json` | `ok=true`, exit 0 | container sensor: internal, read-only, cap-drop ALL, uid 1000, CapEff 0, canary 0, cleanup pulito, stack 20→20 |
| `k5-browser-smoke-2026-12-31.json` | exit 0, 11/11 check | smoke Edge reale console Kraken standalone, incluso Attacker View panel, 0 errori console/pagina, cleanup pulito |
| `kraken-ui-operator-2026-12-31.json` | `ui.ok=true`, exit 0, 14/14 check | smoke Edge reale standalone con fixture operatore: dettaglio sessione redatto (presence flag, comandi redatti, artefatto senza path), filtro context, badge provenienza `observed`/`simulated` senza inferire esecuzione, pannello VM telemetry con stato onesto e viewer 403 con avviso; 0 errori console/pagina, cleanup `clean=true`, stack condiviso 20→20 |
| `kraken-frontend-attacker-view-2026-12-31.json` | exit 0, 20/20 check | E2E browser Edge del pannello Attacker View in `Kraken.tsx` su Vite dev isolato con API mock; 9 profili, MITRE `T1595`/`T1033`, sensore da `extra.kraken.sensor`/`protocol` (non `process_name`), badge `SENSOR`/`LAB`/`UNKNOWN`, dettaglio con `Sensor`/`Context`, 0 errori; screenshot `ui-2026-12-31/frontend_kraken_attacker_view.png` osservato |
| `ui-2026-12-31/*.png` | osservati | screenshot frontend Attacker View |
| `ui-2026-12-31-operator/*.png` | osservati | screenshot standalone: `dashboard_vm_telemetry.png`, `events_detail.png`, `timeline.png` (più le altre schermate K5) |
| `kraken-kvm-vm-probe-2027-01-01.json` | `passed=true`, exit 0, 9/9 check | probe WSL/KVM reale (base locale Ubuntu 24.04): flag QEMU incluso `-no-user-config`, serial QMP, correlazione `candidate` (3389), `time_window_only`, `not_correlated`, redazione ANSI/segreti, stop e cleanup, SHA base invariato |
| `kraken-sandbox-isolation-docker-2027-01-01.json` | `passed=true`, exit 0, 7/7 check | sandbox image Docker disposable: utente `sandbox`, rootfs read-only, `network=none` blocca egress, `timeout 1 sleep 5` → 124 in 1.91 s, kill switch; stack 20→20, immagine test rimossa |
| `kraken-k5-browser-smoke-2027-01-01.json` | `ui.ok=true`, exit 0, 15/15 check | smoke Edge standalone: blocco timeline VM `UNAVAILABLE` onesto e rendering `candidate` con escaping/no path host; 0 errori console/pagina; cleanup `clean=true`, stack 20→20 |
| `kraken-frontend-attacker-view-2027-01-01.json` | exit 0, 21/21 check | E2E browser Attacker View su Vite isolato + API mock; nota handoff timeline/VM nella UI Kraken; 0 errori; screenshot `ui-2027-01-01/frontend_kraken_attacker_view.png` osservato |
| `ui-2027-01-01/*.png` | osservati | screenshot standalone (`timeline.png`, `timeline_vm.png`, ecc.) e frontend; la timeline mostra `High-interaction VM correlation UNAVAILABLE` |

Sintesi discorsive: `docs/benchmarks/5.0/kraken-deception-security.md` (§8–9),
`docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CLAIM_MATRIX.md` (addendum
2026-12-31), `docs/benchmarks/5.0/index.md`.

## 3. Check locali eseguiti

Comandi eseguiti dal worktree di corsia (non dallo stack condiviso):

| Check | Exit | Esito registrato |
|---|---|---|
| `python -m pytest tests/unit/test_attacker_view.py tests/unit/test_k3_actions_camouflage.py tests/unit/test_deception_vm.py tests/unit/test_smtp_sensor.py tests/unit/test_redis_sensor.py tests/unit/test_shell.py tests/unit/test_compose_exposure.py tests/unit/test_vm_preflight_k3b.py -q --no-cov` | 0 | 46 passed (rieseguito dopo hardening CPU/residui) |
| `python -m pytest tests/unit/test_desktop_builder.py tests/unit/test_deception_vm.py tests/unit/test_sensor_telemetry_k3.py tests/unit/test_runner_health.py tests/unit/test_shell.py tests/unit/test_compose_exposure.py tests/unit/test_deception_evidence.py -q --no-cov` | 0 | 72 passed (sessione hardening 2026-12-31) |
| `python -m pytest tests/unit/test_operator_data_k5.py tests/unit/test_deception_vm.py tests/integration/test_events.py tests/unit/test_k3_actions_camouflage.py tests/unit/test_k3_residuals.py tests/unit/test_pagination.py tests/unit/test_schemas.py -q --no-cov` | 0 | 81 passed (dati operatore 2026-12-31); `test_operator_data_k5.py` 7 passed |
| `python -m pytest tests/unit/test_ui_k5.py -q --no-cov` | 0 | 14 passed (dati operatore UI standalone 2026-12-31) |
| `python -m pytest tests/unit/test_operator_data_k5.py tests/unit/test_broker_capture.py tests/unit/test_ui_k5.py tests/unit/test_deception_vm.py tests/unit/test_socket_proxy.py -q --no-cov` | 0 | 186 passed (2027-01-01) |
| `python scripts/k5_browser_smoke.py` (Docker disposable + Edge/Playwright) | 0 | 14/14 check, `ui.ok=true`, 0 errori console/pagina, cleanup pulito, stack 20→20; raw `kraken-ui-operator-2026-12-31.json` |
| `python scripts/k5_browser_smoke.py` (2027-01-01, Docker disposable + Edge/Playwright) | 0 | 15/15 check, `ui.ok=true`, 0 errori console/pagina, cleanup pulito, stack 20→20; blocco VM timeline e rendering candidate; raw `kraken-k5-browser-smoke-2027-01-01.json` |
| `python scripts/test_sandbox_isolation.py --image kraken-sandbox-isolation:k5-20270101 --json-out docs/benchmarks/5.0/raw/kraken-sandbox-isolation-docker-2027-01-01.json` | 0 | 7/7 check, `passed=true`; stack 20→20; immagine test rimossa |
| WSL `python3 services/kraken/scripts/kvm_vm_disposable_probe.py ...` (base locale Ubuntu 24.04) | 0 | 9/9 check, `passed=true`; raw `kraken-kvm-vm-probe-2027-01-01.json` |
| `python -m ruff check` sui file Python modificati | 0 | `All checks passed!` (2027-01-01 inclusi script probe/isolation) |
| `python -m py_compile` su builder/probe | 0 | compilazione OK |
| `npm run lint` in `frontend/` | 0 | 0 errori, 6 warning preesistenti |
| `npm run build` in `frontend/` | 0 | `tsc -b && vite build` OK (dati operatore 2026-12-31) |
| `node scripts/kraken-attacker-view-e2e.cjs` (Vite 5200 + API mock) | 0 | 20/20 check verdi, 0 errori console/pagina (aggiornato 2026-12-31) |
| `node scripts/kraken-attacker-view-e2e.cjs` (2027-01-01, Vite 5200 + API mock, `E2E_OUT_JSON`/`E2E_ART_DIR` verso `2027-01-01`) | 0 | 21/21 check verdi (aggiunto `kraken_ui_handoff_note`), 0 errori console/pagina; raw `kraken-frontend-attacker-view-2027-01-01.json` |
| `git diff --check` | 0 | solo warning CRLF attesi |
| WSL `k3_vm_desktop_live_probe.py` / `k3_vm_boundary_probe.py` (hardening) | 0 | entrambi `ok=true`; raw `kraken-desktop-live-hardening-2026-12-31.json` e `kraken-security-vm-hardening-2026-12-31.json` |

## 4. Come riprodurre in isolamento

Prerequisiti: Linux con `/dev/kvm` (o WSL2 root con KVM), QEMU, `cloud-localds`,
`qemu-img`, Python 3; per il browser Windows con Edge/Playwright e Node.
Usare solo host disposable; niente target esterni; non toccare lo stack
condiviso. Le credenziali decoy delle prove restano in variabili d'ambiente
temporanee o default degli script di provisioning e non vanno stampate né
committate nei raw.

1. Immagine desktop e provision (da WSL/KVM):

   ```bash
   mkdir -p /var/lib/kraken-desktop-prov
   python3 services/kraken/scripts/provision_deception_vm.py \
     --desktop-rdp --output-dir /var/lib/kraken-desktop-prov --rebuild-desktop
   ```

2. Probe desktop e confini (VM disposable, stop automatico e cleanup):

   ```bash
   set -a; . /var/lib/kraken-desktop-prov/deception-vm.env; set +a
   python services/kraken/scripts/k3_vm_desktop_live_probe.py \
     --ssh-key /var/lib/kraken-desktop-prov/id_ed25519 \
     --rdp-user jmorris --timeout 240 --output /tmp/desktop.json
   python services/kraken/scripts/k3_vm_boundary_probe.py \
     --ssh-key /var/lib/kraken-desktop-prov/id_ed25519 \
     --guest-user jmorris --timeout 240 --output /tmp/boundary.json
   ```

   I probe usano la password RDP decoy solo nell'ambiente del processo; non
   loggarla. Verificare `ok=true` e `stop.clean=true` nel JSON.

   Probe WSL/KVM del runtime Deception (base locale, senza endpoint HTTP; in
   WSL come root perché `/dev/kvm` non è accessibile all'utente normale):

   ```bash
   MSYS2_ARG_CONV_EXCL='*' wsl.exe -u root -- python3 \
     /mnt/c/<worktree>/services/kraken/scripts/kvm_vm_disposable_probe.py \
     --base-image /root/vm/ubuntu-clean.qcow2 --boot-wait 20 \
     --raw-out /mnt/c/<worktree>/docs/benchmarks/5.0/raw/kraken-kvm-vm-probe-2027-01-01.json
   ```

3. Container probe, isolamento sandbox e smoke UI (da un checkout del
   worktree, con stack condiviso intatto):

   ```bash
   python services/kraken/scripts/k3_security_container_probe.py
   python scripts/test_sandbox_isolation.py \
     --image kraken-sandbox-isolation:k5-20270101 \
     --json-out docs/benchmarks/5.0/raw/kraken-sandbox-isolation-docker-2027-01-01.json
   docker rmi kraken-sandbox-isolation:k5-20270101
   K5_SMOKE_ARTIFACT_DIR=docs/benchmarks/5.0/raw/ui-2027-01-01 \
     python services/kraken/scripts/k5_browser_smoke.py
   ```

   Lo smoke include i check dati operatore (dettaglio redatto, filtro context,
   badge provenienza, pannello VM telemetry e avviso viewer) e il blocco
   timeline `High-interaction VM correlation` (stato `unavailable` reale e
   rendering `candidate` con escaping); su un host senza VM high-interaction
   verificato lo stato `unavailable` onesto, non una console attiva. Il
   comando va eseguito come script (non `-m`) perché la directory
   `services/kraken/alembic` ombreggia il pacchetto `alembic`. Il test
   isolamento sandbox verifica immagine, utente `sandbox`, rootfs read-only,
   egress bloccato, timeout e kill switch; rimuovere l'immagine con tag
   dedicato al termine.

4. Test e build frontend:

   ```bash
   cd services/kraken
   python -m pytest tests/unit/test_attacker_view.py \
     tests/unit/test_k3_actions_camouflage.py \
     tests/unit/test_deception_vm.py tests/unit/test_smtp_sensor.py \
     tests/unit/test_redis_sensor.py tests/unit/test_shell.py \
     tests/unit/test_compose_exposure.py tests/unit/test_vm_preflight_k3b.py \
     -q --no-cov
   cd ../../frontend && npx tsc --noEmit && npm run build
   ```

5. E2E frontend Attacker View: avviare Vite dev su porta isolata con API
   mockate via Playwright (nessuno stack Aegis/Brain reale), poi eseguire lo
   script committato:

   ```bash
   cd frontend
   VITE_API_URL=http://127.0.0.1:5200/api/v1 npx vite --host 127.0.0.1 \
     --port 5200 --strictPort
   # in un secondo terminale, dalla stessa directory frontend/:
   node scripts/kraken-attacker-view-e2e.cjs
   ```

   Verifica pannello `data-testid="kraken-attacker-view-panel"`, 9 profili,
   MITRE `T1595`/`T1033`, sensore da `extra.kraken.sensor`/`protocol` (non
   `process_name`), badge `SENSOR`/`LAB`/`UNKNOWN`, dettaglio con
   `Sensor`/`Context`, nota handoff timeline/VM (21 check), zero errori
   console/pagina; per default scrive `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2026-12-31.json`
   e `docs/benchmarks/5.0/raw/ui-2026-12-31/frontend_kraken_attacker_view.png`;
   `E2E_OUT_JSON`/`E2E_ART_DIR` permettono di scrivere l'evidenza sotto
   `raw/kraken-frontend-attacker-view-2027-01-01.json` e `raw/ui-2027-01-01/`.
   Usare l'URL completo in `VITE_API_URL` (Git Bash converte `/api/v1` in un
   path Windows). Serve Microsoft Edge e la porta 5200 libera.

## 5. Gate GA ancora aperti

Nessuno di questi è chiuso da questo pacchetto; servono evidenze indipendenti
o ambienti non disponibili in questa corsia.

| Gate | Stato | Criterio di chiusura suggerito |
|---|---|---|
| Analysis `dynamic_analysis` | Aperto/bloccato | Decisione di prodotto + implementazione e contratto API; non sbloccato da questa corsia (contratto `mode=lab` congelato) |
| Security review indipendente | Aperto | Revisione sul tree congelato con findings e retest |
| Escape/CVE/fuzzing QEMU e Docker | Aperto | Test controllati su QEMU/Docker disposable, nessuna credenziale/stack condiviso, report e fix |
| Stress CPU/RAM/disco/PIDs | Aperto | Benchmark ripetibili con limiti misurati e dati in `docs/benchmarks/5.0/` |
| Guest Windows | Aperto | Immagine Windows licenziata + probe confini/hardware equivalenti; oggi solo Debian 12 XFCE/xrdp |
| KVM WSL non-root | Aperto | Accesso `/dev/kvm` non-root documentato e verificato sul target |
| E2E suite/SSO/failure isolation/cockpit | Aperto | Suite completa contro stack Aegis/Brain reale; il pannello Attacker View frontend è verificato solo con API mockate |
| Screen reader reale | Aperto | Sessione NVDA/VoiceOver con esiti registrati |
| K8s/HA/K7 | Aperto | Manifest e prove di riavvio/failover secondo piano 5.0 |
| Workflow CI condivisi | Aperto | Pipeline condivisa con test e artefatti |
| Outbox Kraken→Aegis live | Aperto | Consegna live con retry/idempotenza e evidenza |
| RPO produttivo/notifiche alert | Aperto | Configurazione produttiva + prova di ripristino e allerta |
| Packaging S3/status mount | Aperto | Artefatto/status montato e verificato in deploy |
| Riconciliazione Frontend | Aperto | Verifica dedicata della riconciliazione frontend/Aegis |

Checklist di release: `docs/RELEASE_CHECKLIST_5.0.md`; piani:
`docs/PLAN_5.0.md`, `docs/PLAN_5.0/STATUS.md`,
`docs/KRAKEN_5.0_ACTION_PLAN.md`, `docs/AEGIS_5.0_ACTION_PLAN.md`.

## 6. Rischi residui e limiti di design da non scambiare per difetti nuovi

- **Emulazione, non esecuzione**: 8 sensori container simulano il dialogo;
  solo la VM KVM esegue un sistema reale. Non dichiarare indistinguibilità o
  rilevamento perfetto.
- **Container isolation ≠ VM isolation**: i probe container provano limiti
  di processo/container, non barrier QEMU.
- **Hardening anti-VM incompleto**: brand CPU, DMI e OEM ACPI sono allineati a
  un OptiPlex 7090 con i7-11700, ma feature flag CPU, creator ID ACPI `BXPC`
  (6 tabelle), DMI RAM type 17 generico, side channel timing/KVM e assenza di
  Internet restano osservabili; niente malware reale o anti-sandbox
  commerciale testato.
- **Desktop Linux, non Windows**: XFCE/xrdp su Debian 12; nessun guest
  Windows né licenza in questa corsia.
- **`restrict=on`**: l'assenza di egress è una scelta di sicurezza, non un
  guasto; rende il desktop meno realistico per malware che cerca Internet.
- **Frontend Attacker View**: E2E verificata con API mockate su Vite isolato;
  non è stata eseguita contro lo stack Aegis/Brain reale né con SSO.
- **Telemetria VM e correlazione**: nello smoke la VM high-interaction non è
  disponibile sull'host, quindi il blocco timeline è verificato nello stato
  `unavailable` onesto; il ramo `candidate` è verificato dal probe WSL/KVM
  sul modulo reale (`kraken-kvm-vm-probe-2027-01-01.json`), dai test unitari
  e dal rendering browser con payload iniettato, non da una VM viva nella
  console. La correlazione è solo candidata (overlap finestra + porta guest),
  non prova l'identità dell'attaccante né azioni/keystroke nel guest; il
  serial è allegato solo in `candidate`; nessun guest agent. La redazione
  della console è best-effort sui formati letterali noti (ANSI rimosso prima
  del matching); output guest non fidato può usare formati non riconosciuti.
- **Sandbox container**: il test 2027-01-01 verifica in Docker disposable
  immagine, utente `sandbox`, rootfs read-only, `network=none`, timeout e
  kill switch; non prova l'integrazione live broker+proxy né l'isolamento
  hypervisor. La sandbox resta un container, non una VM.
- **Nessun malware reale**: solo EICAR 68 byte e script innocui con marker;
  nessun dato di esecuzione reale di malware.
- **Dati operativi**: la console Kraken standalone resta la fonte live;
  il frontend Aegis legge dati ingeriti/correlati e non fa proxy operativo.
