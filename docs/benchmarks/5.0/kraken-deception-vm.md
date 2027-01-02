# Kraken Deception high-interaction VM — overhead benchmark (K3b)

Data: 2026-12-30. Base: branch `5.0/par-kraken-deception`, albero
`3ab13b1` più `services/kraken/scripts/benchmark_deception_vm.py` e questo
report. Evidenza raw: `raw/kraken-deception-vm-benchmark-2026-12-30.json`.

## Perimetro e metodo

- Script: `services/kraken/scripts/benchmark_deception_vm.py` (nessuna
  modifica all'immagine base o al seed; work directory temporanea rimossa a
  fine prova; stop di sicurezza in `finally`).
- Host: WSL2 Ubuntu, kernel
  `Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.39`, 14 CPU
  logici, QEMU `8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)`, accesso root a
  `/dev/kvm` (l'utente normale WSL non è nel gruppo `kvm`).
- Provisioning: `scripts/provision_deception_vm.py --output-dir
  /var/tmp/kraken-vm-bench` (Debian 12 genericcloud amd64 qcow2 scaricato con
  verifica SHA512SUMS, seed cloud-init NoCloud, chiave ed25519).
- Guest di prova: Debian genericcloud qcow2, SHA256 base
  `bb108e06add4bcab69b0a4d2129d5cdb9024c51a996d9b8c0ff83993e07db3cb`,
  identico prima e dopo (`base_sha_before == base_sha_after`).
- Configurazione VM: 1024 MiB RAM, 1 vCPU, guest port 22 (SSH decoy), bind
  `127.0.0.1`, 2 cicli start/reset/stop, TTL automatico 10 s.
- Misure:
  - `start_api_seconds`: durata della chiamata `start_vm` (preflight, overlay,
    avvio QEMU, attesa QMP).
  - `boot_to_ssh_banner_seconds`: da fine `start_vm` alla ricezione del banner
    SSH sulla porta hostfwd loopback (proxy di boot/sshd pronto).
  - `settle_seconds`: 15 s dopo il banner SSH, esclusi dalla finestra idle, per
    non attribuire a "idle" il picco di boot/cloud-init.
  - finestra idle: 20 s, 41 campioni ogni 0,5 s di RSS e CPU del processo
    QEMU da `/proc/<pid>/status` e `/proc/<pid>/stat` (percentuale di un core).
  - `reset`: durata API, nuovo boot fino al banner, generazione, porta,
    ricreazione overlay (inode) e uscita del processo precedente.
  - `stop`: durata API, rimozione workspace/state file e processo assente.
  - TTL: start con `ttl_seconds=10`, attesa dello stop automatico, motivo e
    cleanup.
- Comando (da `services/kraken`, dentro WSL):

```sh
python scripts/benchmark_deception_vm.py \
  --base-image /var/tmp/kraken-vm-bench/debian-12-genericcloud-amd64.qcow2 \
  --seed-iso /var/tmp/kraken-vm-bench/seed.iso \
  --work-dir /var/tmp/kraken-vm-bench/runs \
  --cycles 2 --idle-seconds 20 --ttl-seconds 10 \
  --json-out /var/tmp/kraken-vm-bench/report.json
```

## Risultati

Esito: **22/22 check PASS, exit 0**. Dopo la prova:
`runs_left=0`, nessun `qemu-system` residuo, SHA256 immagine base invariato.

| Metrica | Ciclo 1 | Ciclo 2 |
|---|---:|---:|
| `start_api_seconds` | 0,207 | 0,137 |
| `boot_to_ssh_banner_seconds` | 9,032 | 8,520 |
| `start_to_banner_seconds` | 9,239 | 8,657 |
| RSS idle medio (MiB) | 384,104 | 399,250 |
| RSS idle massimo (MiB) | 385,082 | 402,996 |
| CPU idle media (% di 1 core) | 0,50 | 0,75 |
| CPU idle massimo per intervallo (% di 1 core) | 3,997 | 9,991 |
| Overlay massimo in idle (MiB) | 15,438 | 15,500 |
| Serial log (byte) | 57.903 | 58.417 |
| `reset_api_seconds` | 0,251 | 0,270 |
| `reset` fino a nuovo banner SSH (s) | 7,787 | 8,308 |
| `stop_api_seconds` | 0,074 | 0,093 |

Per ogni ciclo: generazione reset `2`, porta host cambiata, overlay ricreato
(inode diverso), processo precedente assente, stop con workspace e state file
rimossi. TTL 10 s: `start_api_seconds=0,131`,
`auto_stop_total_seconds=10,165`, `reason=ttl_expired`, workspace rimosso e
processo assente. Il preflight ha riportato `high_interaction=available`,
`runtime_implemented=true`, `dynamic_analysis=not available`.

## Limiti della misura

- Un solo host di sviluppo WSL2/KVM, una sola configurazione guest
  (Debian/SSH, 1 vCPU/1024 MiB), due cicli: numeri indicativi, non una
  distribuzione statistica né un benchmark di capacità o throughput.
- RSS/CPU misurano il processo QEMU, non tutto l'overhead host (kernel, page
  cache, I/O disco, rete SLIRP) né il carico del servizio Kraken.
- La finestra idle parte dopo 15 s dal banner SSH; il picco di boot/cloud-init
  è escluso e riportato solo come costo on-demand (start-to-banner ~8–9 s).
- Non sono eseguiti test di escape/CVE, stress CPU/RAM/disco/PID, contatori
  firewall/tcpdump, guest Windows/RDP con licenza/media operatore, Docker con
  `--device /dev/kvm`, altre distro/hypervisor o review indipendente.
- K3b completo e GA restano non dichiarati: il benchmark copre l'overhead
  idle/on-demand e l'arresto automatico TTL, non i gate residui.
