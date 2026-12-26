# Kraken 5.0 — preflight runtime VM e blocker K3b/K4b (K3b)

Data: 2026-12-25. Ambito: parte eseguibile K3b senza hypervisor/VM.

## Endpoint preflight (read-only)

`GET /api/v1/ops/runtime/vm-preflight` (permesso `ops:read`, 401 senza auth;
viewer/analyst/admin possono leggerlo). Implementazione:
`app/services/vm_preflight.py`. Non crea, avvia, modifica o elimina VM; non
esegue comandi; non apre socket.

Risposta:

- `platform` (linux/windows/altro), `available` (bool, sola idoneità
  dell'host), `runtime_implemented` (false), `reasons` (lista);
- `checks`: `hypervisor_kvm`/`hypervisor_vm`, `memory` (minimo 2 GiB
  disponibili), `disk` (minimo 5 GiB liberi su `DATA_DIR`);
- `limits`: `max_concurrent_vms=1`, `vm_timeout_seconds=300`,
  `vm_ttl_seconds=900` (valori dichiarati, non applicati da un runtime
  inesistente);
- `profiles`: `high_interaction` e `dynamic_analysis` con
  `status: available|not available` e `reason`;
- `provisioning: "not implemented: no VM image is created, started or reset
  by this preflight"`;
- `egress_policy`: richiesta deny-by-default per profili futuri, non
  verificata su questo host.

Comportamento su questo host (Windows 11, senza runtime VM gestito):
`available=false`, `hypervisor_vm ok=false`, entrambi i profili `not
available`, reason esplicita. Su Linux il check richiede `/dev/kvm`; con KVM,
RAM e disco sufficienti `available=true` (host pronto) ma
`runtime_implemented=false` e i profili restano comunque `not available` con
motivo esplicito: nessuna VM viene creata, avviata, resettata o sottoposta a
prove di isolamento e l'egress non è verificato (nessun claim di supporto
VM). Il preflight è read-only e non crea `DATA_DIR`: se la directory manca,
la misura dello spazio usa l'antenato esistente più vicino.

Test: `tests/unit/test_vm_preflight_k3b.py` (6 test: Windows, Linux senza
KVM, RAM insufficiente, Linux con KVM+risorse con profili `not available`,
nessuna creazione di `DATA_DIR`, endpoint 401/contratto). Il test con KVM
simulato verifica solo la logica di preflight, non una VM reale.

## Cosa resta bloccato e prerequisiti

K3b completo (wizard preflight+provisioning guidato, immagini gratuite,
lifecycle, snapshot pulito, reset, diagnostica; VM disposable per sessione,
egress negato, niente clipboard/cartelle/USB, TTL, limiti CPU/RAM/disk)
richiede un host Linux/KVM dedicato con licenza/hypervisor e permessi
verificati, più una VM/immagine pulita. Questo ambiente non ha KVM né VM
Windows guest dedicate; nessuna prova di isolamento/escape/egress può essere
eseguita qui.

K4 detonazione dinamica (CAPE opzionale) e K4b cyber-range multi-host
richiedono lo stesso tipo di risorse (host KVM e VM/host indipendenti) o un
CAPEv2 esterno isolato; restano bloccati e non dichiarati supportati. Il
native lab attuale resta bounded e locale, non è il cyber-range K4b.

K7 HA/Kubernetes e failover multi-host richiedono nodi/host indipendenti non
disponibili; decisione rinviata dopo benchmark K7 e prova multi-host.

## Passo successivo per chi avrà l'host

1. Host Linux con `/dev/kvm` utilizzabile dal processo Kraken (o servizio VM
   separato), CPU con virtualizzazione, ≥ 8 GiB RAM liberi e ≥ 20 GiB disco.
2. Immagine guest pulita e gratuita (per Windows l'operatore fornisce media
   e licenza; nessuna immagine redistribuita).
3. Provisioning idempotente con snapshot pulito, reset dopo ogni sessione,
   TTL, rete isolata e deny egress; test negativi di accesso host/LAN/
   Internet e di escape; poi collegare `available` del preflight a
   `analysis-capabilities`/profili.
