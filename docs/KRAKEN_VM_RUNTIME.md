# Kraken 5.0 — preflight runtime VM e blocker K3b/K4b (K3b)

Data: 2026-12-26. Ambito: parte eseguibile K3b senza hypervisor/VM.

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

## Spiegazione in API e UI (2026-12-26)

`GET /api/v1/ops/analysis-capabilities` ora include:

- `managed_vm_profiles`: `runtime_implemented`, `host_ready`, `reasons`,
  `profiles` (`high_interaction`/`dynamic_analysis` con `status`/`reason`),
  `provisioning`, `egress_policy` e `fallback: "none: static analysis stays
  available; the native lab is an in-process simulation, not a VM sandbox"`;
- per l'engine `detonation`: `managed_vm_profile=dynamic_analysis`,
  `managed_vm_status`, `managed_vm_reason`; quando l'engine esterno non è
  configurato, `reason` include il motivo dei profili VM non disponibili e
  dichiara che non c'è fallback al native lab né a modalità statiche;
- descrizione esplicita che l'engine detonation usa un worker/CAPEv2 esterno
  configurato esplicitamente, non il profilo VM gestito, e non fa fallback al
  native lab.

La UI `analysis.html`/`analysis.js` mostra `#analysis-managed-vm` con il
motivo dei profili VM non disponibili (testo da `managed_vm_profiles`,
`textContent`) mantenendo disponibile il triage statico. Il native lab non
viene offerto come sostituto di un profilo VM.

Test: `tests/unit/test_vm_preflight_k3b.py` (6 test: Windows, Linux senza
KVM, RAM insufficiente, Linux con KVM+risorse con profili `not available`,
nessuna creazione di `DATA_DIR`, endpoint 401/contratto),
`tests/unit/test_analysis_engines.py::test_analysis_capabilities_and_engine_validation`
(contratto `managed_vm_profiles`, motivo detonation e assenza fallback) e
`test_external_detonation_keeps_managed_vm_profiles_not_available`
(parametrizzato `http` e `cape`: con detonation esterna configurata l'engine
è available, ma `managed_vm_profiles` resta `not available` con
`runtime_implemented=false`, motivo per entrambi i profili, fallback
`none:...` e preflight `runtime_implemented=false`);
`tests/unit/test_ui_k5.py` verifica l'elemento UI e il riferimento JS. Il test
con KVM simulato verifica solo la logica di preflight, non una VM reale.

## Gate high-interaction / isolamento guest: BLOCKED

Il native lab è in-process (`process_isolation=false`,
`guest_isolation=false`, `shared_host_loopback=true`) e non soddisfa il confine
richiesto. Nessuna soluzione basata su container viene dichiarata equivalente.
Su questo host il gate resta **BLOCKED** finché non esistono runtime/hardware
e prove sotto.

### Requisiti tecnici minimi

1. Host Linux dedicato con `/dev/kvm` utilizzabile dal processo/servizio VM,
   CPU con virtualizzazione, almeno 8 GiB RAM liberi e 20 GiB disco liberi;
   permessi verificati (niente Docker privilegiato).
2. Hypervisor/libvirt o QEMU gestito da Kraken con provisioning idempotente di
   una VM guest pulita da immagine snapshot; per Windows media e licenza
   forniti dall'operatore, nessuna immagine redistribuita.
3. Rete guest isolata: bridge/tap dedicato senza route verso host/LAN/Internet,
   politica egress deny-by-default verificata anche a livello di hypervisor/
   firewall, DNS assente o filtrato; niente condivisione clipboard, cartelle,
   USB o socket host.
4. Limiti applicati e misurati: CPU (vCPU quota), RAM, storage, PIDs/processi
   guest, timeout sessione e TTL (900 s), reset da snapshot pulito tra sessioni,
   cleanup delle risorse create (VM, dischi, rete, processi).
5. Separazione credenziali: nessun segreto host montato nella guest; output
  /log raccolti senza password né dump di memoria non necessari.

### Prove e criteri di accettazione richiesti

| Prova | Criterio |
|---|---|
| Preflight reale | `/ops/runtime/vm-preflight` su host KVM dedicato: `available=true` con `runtime_implemented=true` solo dopo provisioning reale; altrimenti profili `not available` |
| Lifecycle VM | Creazione da snapshot pulito, avvio, timeout/TTL, stop, reset e cleanup verificati; nessun residuo dopo il ciclo |
| Isolamento rete negativo | Dalla guest: host, LAN, Internet, metadata/IMDS e DNS non raggiungibili (test negativi registrati); egress tentato e bloccato |
| Isolamento host negativo | Nessun accesso a filesystem host, socket Docker, dispositivi, clipboard/cartelle condivise o processi host; tentativi di escape falliti e registrati |
| Limiti risorse | CPU/RAM/storage/PIDs misurati e limitati; esaurimento controllato senza impatto su API/DB host |
| Reset e concorrenza | Dopo reset nessun artefatto di sessione precedente; un solo profilo VM attivo (`max_concurrent_vms=1`) e richieste concorrenti rifiutate in modo esplicito |
| Evidenza | Esecuzione su ambiente disposable approvato, log/exit code e pulizia; nessun campione malevolo o test di escape su host condiviso/non isolato |

Tutte le prove su guest/escape restano da eseguire: richiedono host KVM/VM
disposable non disponibile in questa corsia. K4 detonazione dinamica (CAPE
opzionale) e K4b cyber-range multi-host richiedono lo stesso tipo di risorse o
un CAPEv2 esterno isolato; restano bloccati e non dichiarati supportati. Il
native lab attuale resta bounded e locale, non è il cyber-range K4b.

K7 HA/Kubernetes e failover multi-host richiedono nodi/host indipendenti non
disponibili; decisione rinviata dopo benchmark K7 e prova multi-host.

## Passo successivo per chi avrà l'host

1. Fornire l'host Linux/KVM con i requisiti sopra e un'immagine guest pulita
   con licenza/media dove necessario.
2. Implementare provisioning, snapshot/reset, rete isolata e limiti risorse nel
   servizio VM (non nel native lab), collegandoli a `VM_RUNTIME_IMPLEMENTED` e
   al preflight.
3. Eseguire la matrice di prove negative su ambiente disposable e allegare
   evidenza; solo allora aggiornare `managed_vm_profiles`/UI, matrice claim e
   security review. Fino ad allora i profili restano `not available` e il gate
   high-interaction resta **BLOCKED**.
