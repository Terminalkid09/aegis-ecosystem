# Soak 7 giorni e HA/K8s — prerequisiti, preparazione VM e piano operativo

Data verifica: 2026-12-31 (chiusura preflight il 2026-12-31T19:59Z; copia
evidenze il 2027-01-01). Stato: **preflight 1 h chiuso con PASS al secondo
tentativo (primo fallito per timeout client transitori); soak 7 giorni non
avviato; drill HA WSL same-kernel PASS; gate HA/K8s multi-host OPEN.**

## 1. Verifica ambiente

| Controllo | Esito 2026-12-31 | Note |
|---|---|---|
| KVM in WSL2 Ubuntu | **presente**: `/dev/kvm` (`crw-rw---- root kvm`) e CPU con `vmx` | usato per avviare la copia della VM in KVM |
| VM `aegis-gate` originale | **intatta**: `/root/vm/aegis-gate.qcow2` 15 GiB con snapshot `pre-rc2-20261228` | non modificata; si lavora su una copia |
| Copia VM `aegis-gate-rc3.qcow2` | **avviata in KVM e spenta a fine verifica**: 6 vCPU, 4 GiB RAM, 3.8 GiB visti dal guest, Ubuntu 24.04.5, kernel `6.8.0-155-generic`, 89 GiB liberi | snapshot `pre-rc2-20261228` applicato alla copia; SSH `aegis@127.0.0.1:2222` con key `/root/vm/id_ed25519`; seriale `/root/vm/gate-rc3-serial.log` |
| Host sempre acceso | **aperto**: laptop Windows 11; dopo la fine del preflight l'host è sospeso ed è ripreso il 2027-01-01T09:26Z | per 7 giorni reali serve host dedicato sempre acceso o laptop con sonno disabilitato e alimentazione stabile |
| Sorgenti RC nel VM | **sincronizzati**: `git archive` di HEAD `1be772b` in `/opt/aegis` | vecchio stack e volumi rimossi dalla copia VM (Redis bloccato sul vecchio AOF); `.env` e `docker-compose.gate.yml` preservati |
| Immagini RC nel VM | **ricostruite nella VM**: `aegis-brain d69905532d1b` (228 MB), `aegis-frontend b43cf0ab5f1d` (31 MB), `aegis-dnsmasq a3b7a6bb7031` (3.83 MB) | build 5.0.0 dal tree RC; `docker compose -f docker-compose.yml -f docker-compose.gate.yml up -d`; override risorse `AEGIS_BRAIN_CPUS=3 AEGIS_BRAIN_MEM_LIMIT=1g BRAIN_WORKERS=2` per i 6 vCPU/3.8 GiB del guest |
| Stack RC nel VM | **healthy**: 6 container su (`aegis-brain`, `aegis-caddy`, `aegis-dnsmasq`, `aegis-frontend`, `aegis-postgres`, `aegis-redis`) | `/health/ready` → `status=ready` (database, redis, pipeline, pki, mtls healthy; ollama unhealthy come storico); Alembic `0034`; metadata in `docs/benchmarks/5.0/raw/soak-preflight-2026-12-31/environment.txt` |
| Preflight 1 h | **PASS al 2° tentativo**: `2026-12-31-preflight-rc3b` (18:58:58Z→19:59:00Z, 3601.8 s, 12 campioni, 0 errori, 0 health failure, 0 lost, 28062 richieste accettate, crescita RSS max 14.9 MB Brain); 1° tentativo `rc3` fallito per 15 errori HTTP client e 1 health failure transitori con server healthy | raw `raw/soak-preflight-2026-12-31/`; dettagli sotto e in `soak-7d.md` |
| Evidenza precedente | `2026-12-20-7d-rc`: fallito dopo 88 campioni / 26.287 s (7,3 h su 604.800 s), 6 errori HTTP, nessun report finale | `soak-7d.md`; nessun PASS, nessun dato ritoccato |

### 1.1 Prerequisiti soak 7 giorni (gate RC)

1. **Congelare l'RC**: commit `1be772b` (docs) su codice `87470b2` + fix
   packaging `575cfd7`; immagini VM Brain `d69905532d1b`, frontend
   `b43cf0ab5f1d`, dnsmasq `a3b7a6bb7031`; SHA di `scripts/soak_7d.py`
   (`7febdb3e…67a41`) e Dockerfile registrati in `environment.txt`.
2. **Preparare il VM**: fatto sulla copia `aegis-gate-rc3.qcow2` con KVM;
   stack RC healthy, DB/alembic `0034`, spazio disco sufficiente (89 GiB
   liberi). La VM originale e lo stack live `127.0.0.1:13000` non sono toccati.
3. **Host stabile**: alimentazione accesa, sospensione sospesa, nessun reboot
   programmato, WSL2/Docker Desktop senza aggiornamenti automatici; preferire un
   host dedicato. Un sonno/reboot = tentativo fallito.
4. **Preflight breve (1 h, 20 agenti)**: eseguito nella VM copia con lo stesso
   stack e gli stessi parametri; richiede `passed=true`, `failures=[]`,
   `errors=0`, `lost_delta=0`.
   - `2026-12-31-preflight-rc3` (17:56:04Z→18:56:07Z): **FAILED**, 12 campioni,
     elapsed 3602.2 s, gaps `[]`, lost 0, enroll_fail 0, accepted 24763/24767,
     **errors 15**, **health_failures 1**. Brain `Restarts=0`, `OOMKilled=false`,
     nessuna risposta applicativa non-200 dopo i 429 di enroll; il campione
     fallito alle 18:16:37 non ha riga di accesso `/health/ready` e i 15 errori
     client sono tra 18:21:49 e 18:26:52: timeout client transitori con server
     healthy; causa esatta non isolata (host/VM o percorso client/rete).
   - `2026-12-31-preflight-rc3b` (18:58:58Z→19:59:00Z, nuovo tag): **PASSED**,
     12 campioni, elapsed 3601.8 s, gaps `[]`, health_failures 0, errors 0,
     enroll_fail 0, duplicates 0, lost 0→0, accepted=reports=heartbeat=28062,
     crescita RSS max 14.9 MB; exit 0. Raw in
     `docs/benchmarks/5.0/raw/soak-preflight-2026-12-31/` (`failed-rc3/`,
     `passed-rc3b/`, `environment.txt`, `README.md`).
   - Limite: dopo la fine di `rc3b` il laptop host si è sospeso (ripreso
     2027-01-01T09:26Z): conferma che il run di 7 giorni richiede un host
     sempre acceso.
5. **Run ufficiale** (solo dopo 1–4 e solo con esito preflight PASS), nella VM
   copia come root (per `docker stats`):
   ```bash
   sudo -n python3 /opt/aegis/scripts/soak_7d.py --agents 20 --duration 7d \
     --sample-interval 300 --base http://127.0.0.1:8000 \
     --out-dir /opt/aegis/soak-7d \
     --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
     --require-docker --tag 2026-12-31-7d-rc3
   ```
   Soglie: `passed=true`, `errors=0`, `lost_delta=0`, `health_failures=0`,
   `enroll_fail=0`, nessun gap > 330 s (incluso il tratto finale),
   `elapsed_s` in `[604650, 605400]`, crescita RSS per container ≤ 128 MiB.
6. **Chiusura**: copiare JSONL, JSON finale, seriale VM e `docker ps` nel repo;
   dichiarare PASS solo con report finale completo. In caso di fallimento
   documentare gap/contatori e ripartire con un nuovo tag, senza patch.

### 1.2 Prerequisiti HA / Kubernetes multi-host

| Prerequisito | Stato attuale | Cosa serve per il gate |
|---|---|---|
| Due o più host indipendenti | **assente**: drill 2026-12-23 e nuova riesecuzione 2026-12-31 con due namespace WSL sullo stesso kernel (`6.6.87.2`); esiste una sola VM Linux `aegis-gate` (usata per il preflight) | due host fisici/VM su kernel/hypervisor distinti, oppure cluster K8s ≥ 3 nodi |
| PostgreSQL HA | compose single-instance; WSL drill con streaming replication + VIP, stesso kernel | PostgreSQL gestito con replica e promozione automatica (Patroni/RDS/Cloud SQL) o procedura operator con RTO/RPO misurati |
| Redis HA | `docker-compose.ha.yml` aggiunge solo una replica; master single-instance; Sentinel non incluso | Redis Sentinel a 3 nodi (quorum) o Redis gestito con failover; test perdita master |
| Storage condiviso | volumi locali; chart con `existingClaim` per PKI/artifact/dnsmasq | S3/MinIO condiviso o PVC ReadWriteMany; verifica coerenza chiavi PKI/firma OTA |
| Bilanciamento/DNS/TLS | Caddy su singolo host; chart Ingress nginx con `values-ha.yaml` | LB/VIP o Ingress con TLS reale e health check; DNS stabile |
| Connection budget | documentato in `HA.md` | `replicas × (pool_size + max_overflow)` sotto `max_connections`; valutare PgBouncer |
| Segreti e migrazioni | Secret/`existingSecret`; Alembic con advisory lock | secret reali fuori dal repo; backup/restore provato su DB gestito |
| Failover drill | **PASS WSL same-kernel 2026-12-31**: `scripts/tests/wsl_multihost_failover_drill.sh` exit 0, `passed=true`, PG `primary replica`→`unknown primary` via VIP, Redis Sentinel `172.28.10.11:6379`→`172.28.10.12:6379`, 2 Brain `/health/ready` ready, `lost 0→0`, probe preservati, restore check verdi; raw `raw/ha-wsl-multihost-2026-12-31/` | misurare RTO/RPO su host indipendenti, promozione PG/Redis e recupero storage; registrare topologia e log |

L'operatore ha indicato «Usa le vm wsl» come ambiente disponibile per questa
area. Le VM WSL presenti sono la VM Linux `aegis-gate` (una sola, usata per il
preflight soak), una VM Windows e la VM CAPE Windows; non esiste una seconda VM
Linux configurata per il failover. Il drill disponibile è stato quindi
rieseguito sull'host WSL con due namespace: resta probante per il percorso
prodotto e il ripristino, ma **non** per un secondo kernel/host indipendente.

### 1.3 Piano HA in 4 fasi (quando ci sono host/servizi esterni)

1. **Topologia**: 2 host applicativi Brain/frontend + PostgreSQL gestito/replicato
   + Redis Sentinel 3 nodi + S3/MinIO + LB/VIP; threat model e segreti.
2. **Deploy**: chart `charts/aegis/values-ha.yaml` (3 repliche, PDB, anti-affinity,
   PG/Redis esterni, `existingClaim`) o Compose HA su host separati.
3. **Drill**: uccidere un Brain, poi il primario PostgreSQL, poi il master Redis,
   uno per volta; verificare `/health/ready`, ingest senza perdita e coerenza PKI.
4. **Chiusura**: riportare RTO/RPO e limiti residui in `docs/HA.md` e
   `docs/benchmarks/5.0/`; il gate GA resta NOT REACHED finché non esistono
   evidenze su host indipendenti.

## 2. Stato e limiti

- Fatto: copia VM `aegis-gate-rc3` in KVM con RC `1be772b` ricostruito e stack
  healthy (Alembic `0034`); preflight 1 h chiuso con **PASS** al secondo
  tentativo (`rc3b`, dopo `rc3` fallito per timeout client transitori); drill
  HA WSL same-kernel rieseguito PASS sul tree corrente; copia VM spenta e VM
  originale intatta.
- Non fatto: soak 7 giorni (`2026-12-31-7d-rc3` non avviato), drill HA
  multi-host/K8s su host indipendenti. Il gate soak/HA resta **OPEN/BLOCKED**
  su host stabile per 7 giorni e su servizi/host indipendenti.
