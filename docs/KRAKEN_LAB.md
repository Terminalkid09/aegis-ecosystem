# Kraken Lab — retired backend and shared runtime

**Status 2026-12-30:** the native Lab/cyber-range backend has been **retired**.
Kraken 5.0 has two product areas: **Deception/Honeypot** and **File Analysis**.
Lab/cyber-range is not a third product, not an autonomous navigation area and
not a GA claim. K4b (multi-host cyber-range, red/blue scenarios, scoring) is
out of GA scope and is not developed further. The old in-process simulation
must not be presented as a professional cyber-range or as guest/VM isolation.

This file replaces the former implementation and topology reference. The
removed code remains available in git history; historical live evidence is in
`docs/benchmarks/5.0/kraken-lab.md` and must be read as history, not as current
capability.

## What was removed (2026-12-30)

Backend removal owned by the Deception/Pipeline lane:

- `/api/v1/lab/*` routes (`templates`, `validate`, `status`, `start`, `stop`,
  `events`, `evidence`, `history`, plus the former topology routes); router
  include and tag removed.
- Services `app/services/lab_bridge.py`, `lab_runtime.py`, `lab_topology.py`
  and `app/api/v1/endpoints/lab.py`.
- Built-in topology templates `services/kraken/lab_topologies/*.yaml`
  (`enterprise-dmz`, `redteam-range`, `redteam-assault`).
- Dedicated tests `tests/unit/test_lab_wave7.py` and the Lab measurement script
  `scripts/measure_native_lab.py`.
- `lab:validate` permission; analyst no longer has any Lab permission.
- Shutdown hook and in-process "native lab" wording in `app/main.py`,
  `app/api/v1/router.py`, `app/api/v1/endpoints/ops.py`.

The retired routes return 404. Regression coverage:
`tests/unit/test_rbac.py::test_retired_lab_routes_are_gone_and_lab_run_history_stays`.

## What remains (historical records only)

- `LabRun` model and its migration are retained so existing databases and
  historical evidence stay readable.
- `/api/v1/ops/lab-runs`: `GET` lists historical runs with pagination
  (`data:read`); `POST /lab-runs` and `POST /lab-runs/{run_id}/finish` remain
  admin-only writes guarded by the retained `lab:control` permission. They are
  legacy record endpoints, not a Lab runtime.
- `lab_runs` counter in `/ops/...` overview counts historical rows only.

No Lab listener, topology validator, template, in-process event capture or
automatic ingestion runs in Kraken.

## Shared runtime primitives (internal infrastructure, not a Lab product)

These components are shared by Deception/Honeypot and File Analysis (or by the
Docker broker boundary). They are **not** a third product and are not exposed
as a cyber-range:

| Component | Internal role | Not provided |
|---|---|---|
| `app/services/vm_preflight.py` | Readiness preflight condiviso (KVM, risorse, permessi) + stato profilo Deception; `dynamic_analysis` resta `not available` con motivo | Nessun runtime Analysis; nessun fallback silenzioso |
| `app/services/deception_vm.py` | Runtime Deception high-interaction opt-in: QEMU/KVM disposable, overlay qcow2, TTL/reset/stop/cleanup, serial log one-way + QMP, egress bloccato (`restrict=on`), hostfwd solo loopback; API `/ops/deception/vm` admin-only; provisioning `scripts/provision_deception_vm.py` idempotente | Non abilita Analysis `dynamic_analysis`; nessuna immagine RDP/Windows inclusa; escape/stress hypervisor e benchmark non eseguiti |
| `app/services/sandbox_policy.py` | Fixed policy for ephemeral sandbox containers (network `none`, read-only rootfs, cap drop ALL, no-new-privileges, memory/CPU/PIDs/tmpfs limits) | Container isolation is **not** VM/guest isolation |
| `socket_proxy/server.py` | Allowlisted Docker API broker boundary (only sandbox create/start/inspect/archive/exec/stop, activation container controls); dangerous operations denied (see README threat model) | No arbitrary Docker API, host mounts, privileges, host network/PID, devices, extra capabilities, images pull/list/build or socket access |
| `app/services/docker_manager.py` | Broker client used by the shared sandbox path | No Lab runtime |
| `app/services/activation.py` | Client for the internal activation controller; normalizes all-`unknown` container states to `available=false` with an explicit error | Controller still uses historical mode label `lab` for broker activation (handoff below) |
| `app/services/scenario.py` | Scenario/preset helpers retained for deception/sensor flows | No Lab topology/scoring engine |
| `app/services/file_analysis.py`, `app/services/detonation.py` | File Analysis detonation path and provider boundary (owned by Analysis lane; contract handoff in `docs/KRAKEN_VM_RUNTIME.md`) | No VM available without proven KVM/guest host; static analysis stays available |

Deception support is intentionally distinguished:

- **Emulators:** protocol handlers/banners in the honeypot services; not a full
  host and not a VM.
- **Containers:** isolated honespot/RDP desktop containers on internal
  `kraken_honeypot` network with no published ports; the RDP cap allowlist and
  socket-proxy policy are enforced. Container isolation is not VM isolation.
- **VM/high-interaction guest profile:** runtime Deception implementato il
  2026-12-30 (`deception_vm.py`, API `/ops/deception/vm`, opt-in con
  `DECEPTION_VM_ENABLED=true` e immagine base configurata/provisionata).
  Disponibile solo su host Linux/KVM con permessi `/dev/kvm`; prova live WSL
  Ubuntu/KVM 27/27 check PASS (egress host/LAN/Internet/DNS bloccato, no share
  host, reset pulito, TTL/cleanup, serial one-way). Il profilo Analysis
  `dynamic_analysis` resta non implementato e non viene sbloccato. L'escape
  hypervisor/CVE e il benchmark overhead formali restano da fare; nessuna
  immagine RDP/Windows è inclusa nel repo.

## Historical in-process simulation (for context only)

## Native lab ritirato e profili VM (aggiornamento 2026-12-31)

The retired native Lab was an in-process asyncio simulation inside the Kraken
API process. It bound at most 8 loopback aliases (`127.77.0.x`) with 16
emulated listeners (SSH/HTTP/Telnet/FTP), stored at most 500 events in memory
per run, had a fixed 900 s TTL, and wrote `LabRun` plus `lab`-tagged
`AttackEvent`/outbox rows on stop. It had **no** VM, container, network
namespace, filesystem, process or CPU/RAM/storage isolation; any local process
could connect to the loopback aliases. It was never a substitute for the
VM-backed high-interaction profile and was not a cyber-range. Its removal is
the applied product decision, not a temporary toggle. Native lab TTL,
connection caps and loopback-only binds are not guest isolation.

I due profili VM sono distinti e usano runtime separati:

- **`dynamic_analysis` (File Analysis)** — `app/services/qemu_vm_runtime.py`:
  golden image Linux pre-provisionata, overlay per sessione, campione/config
  read-only, `-nic none`, serial evidence e cleanup verificato. Gate reale su
  WSL2/KVM (guest Linux disposable) **PASS** il 2026-12-30 (evidenza in
  `docs/benchmarks/5.0/raw/`). Restano **BLOCKED/NOT PROVEN** guest Windows,
  escape e stress/concorrenza reali su host fisico, contatori firewall e review
  indipendente. Dettagli, matrice di accettazione e requisiti Compose in
  `docs/KRAKEN_VM_RUNTIME.md` (Parte A).
- **`high_interaction` (Deception)** — `app/services/deception_vm.py`: QEMU/KVM
  disposable opt-in (`DECEPTION_VM_ENABLED`, immagine base, seed), overlay
  qcow2, hostfwd solo loopback, serial one-way + QMP, TTL/reset/stop/cleanup.
  Prova live WSL Ubuntu/KVM **27/27 check PASS** e benchmark overhead
  **22/22 PASS** il 2026-12-30. KVM-ready da solo non avvia VM. Dettagli in
  `docs/KRAKEN_VM_RUNTIME.md` (Parte B).

Il preflight read-only `GET /api/v1/ops/runtime/vm-preflight` riporta entrambi i
profili con stato e motivi separati (`profiles.dynamic_analysis`,
`profiles.high_interaction`, `deception_vm`). Un host KVM-ready senza golden
image/manifest attestato resta `blocked`/`not_available` con motivo esplicito;
nessun profilo ricade sul native lab o sul triage statico come se fosse
detonazione, e la UI non usa un fallback in-process. Container/RDP non sono VM
e non vengono dichiarati equivalenti. Il gate K3b completo/GA non è dichiarato
chiuso dalla sola prova Deception né dalla prova Linux/KVM di Analysis.

## Handoffs

### Kraken Console / UI (owner 03)

Pulizia UI Lab eseguita in questa lane il 2026-12-30: rimossi
`#native-lab-panel` e `lab.js` da `dashboard.html`, rimosso
`static/js/lab.js`, aggiornati testi `activation.js`/`analysis.js` (resta
substring `"not a VM sandbox"`), tab "Lab history" read-only e rimossa la form
`#lab-form` in `operations.html`/`operations.js`; aggiunto test
`test_ui_k5.py::test_retired_lab_ui_is_cleaned_up` (10 test UI verdi).
Handoff frontend chiuso il 2027-01-01 nella corsia `feat/frontend-ux-5.0`:
`frontend/e2e/live-kraken-lab.spec.ts` ritirato e
`frontend/scripts/capture-demo-walkthrough.mjs` riscritto senza alcun blocco Lab
(ora copre filtri Aegis e Kraken dashboard/events/analysis via SSO reale).
Restano fuori perimetro il packaging Compose/test legacy che citano il vecchio
Lab. Non aggiungere nuove chiamate `/lab/*` né presentare Lab come feature GA.

Handoff Frontend chiuso il 2027-01-01: `frontend/e2e/live-kraken-lab.spec.ts`
rimosso e sostituito da `frontend/e2e/live-kraken-pages.spec.ts`
(`E2E_LIVE_KRAKEN_UI=1`, verifica Deception/Analysis e assenza del Lab);
`frontend/scripts/capture-demo-walkthrough.mjs` non apre più il Lab e salva
`19-kraken-deception.png` e `19b-kraken-analysis.png`. Il test live non è
stato eseguito in questa sessione; il packaging/compose non ha più richiami
`/api/v1/lab/*` nell'ispezione mirata. Non aggiungere nuove chiamate `/lab/*`
né presentare Lab come feature GA.

### Core / coordinator

- `LabRun` model/migration, `Topology` relation, `lab:control` permission and
  contract C6 (`docs/PLAN_5.0/CONTRACTS.md`) / ADR
  `docs/adr/0001-kraken-lab-backend.md`: decide whether to freeze or remove the
  legacy `/ops/lab-runs` write endpoints and permission in a dedicated schema
  change. This lane kept them for history compatibility.
- Activation controller (`services/kraken/activation/main.py`, outside this
  lane): it accepts mode literal `lab` and emits `resource_cost.lab`. The app
  client now reports `available=false, mode=unknown, error=...` when all
  container states are `unknown`; renaming the activation mode/response keys
  needs a coordinated API/UI change.
- Riferimenti documentali Kraken-owned aggiornati il 2026-12-30
  (`KRAKEN_RBAC.md`, `KRAKEN_FRONTEND_HANDOFF.md`, `KRAKEN_CI_RELEASE.md`,
  `KRAKEN_SENSOR_TELEMETRY.md`, `KRAKEN_VM_RUNTIME.md`, ADR/benchmark con nota
  storico). Il 2027-01-01 sono stati ritirati anche i residui Frontend
  (`live-kraken-lab.spec.ts` → `live-kraken-pages.spec.ts`,
  `capture-demo-walkthrough.mjs` senza Lab); `scripts/k2_compose_lifecycle.py`
  non contiene richiami al Lab nell'ispezione mirata.

### File Analysis lane

Nessun sorgente Analysis modificato per il runtime VM Deception: il profilo
`dynamic_analysis` resta non implementato/non disponibile e
`tests/unit/test_deception_vm.py::test_deception_vm_does_not_unlock_analysis_dynamic_profile`
verifica che anche con Deception `high_interaction=available` l'upload
`kraken,detonation` resti rifiutato senza fallback. Vedi
`docs/KRAKEN_VM_RUNTIME.md` per configurazione, policy, prova live e limiti.

## Current verification

- `pytest tests/unit/test_deception_vm.py tests/unit/test_vm_preflight_k3b.py
  tests/unit/test_analysis_engines.py tests/unit/test_rbac.py
  tests/unit/test_ui_k5.py tests/unit/test_broker_capture.py
  tests/unit/test_socket_proxy.py tests/unit/test_docker_manager.py
  -q --no-cov` — **196 passed, exit 0** (2026-12-30): runtime VM Deception,
  preflight/lockout Analysis, RBAC/audit, UI cleanup, broker capture tmpfs e
  socket proxy/docker manager. Suite mirata estesa (aggiunti compose
  exposure, activation honesty, health broker, security, K3 residual/
  telemetry/pipeline/deception evidence/rdp log shipper) → **294 passed,
  exit 0** in 41,27 s; `ruff check app tests` e script modificati puliti
  exit 0; `check_compose_limits.py` e `check_compose_overlays.py` PASS,
  exit 0.
- Test Linux-only in WSL: `test_source_ip_linux.py` e `test_smb_engine.py`
  **2 passed, exit 0**.
- Prova live Deception VM WSL/KVM: **27/27 PASS, exit 0**; prova live broker
  disposable e RDP live: exit 0 (dettagli in `docs/KRAKEN_VM_RUNTIME.md` e
  `docs/KRAKEN_SENSOR_TELEMETRY.md`).
- `pytest tests/unit/test_socket_proxy.py tests/unit/test_compose_exposure.py
  -q --no-cov` — proxy allowlist/negative policy e network/socket boundary.
  Il limite tmpfs `/home/sandbox` del broker è stato corretto e verificato
  (cattura di `/tmp` e `/home/sandbox` con prova disposable).
