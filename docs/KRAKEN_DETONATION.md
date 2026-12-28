# Kraken — detonazione file: opzioni gratuite e CAPEv2 self-hosted

Data: 2026-12-19 (ricerca e adattatore); **aggiornamento 2026-12-20: verificato live**
su CAPEv2 locale con guest Windows 11 e snapshot `cape_clean` (task batch:
4 processi, 7 segnali, `provenance=detonation:cape:3`). Evidenza:
`docs/benchmarks/5.0/raw/cape-live-2026-12-20/`. Resta un lab a VM singola,
con campioni benefici; non e' una prova di produzione o di famiglie malware.

## Risposta breve

Non c'è un servizio esterno pubblico che sia allo stesso tempo gratuito,
adatto a campioni aziendali confidenziali e compatibile con il contratto
`DETONATION_URL` senza sorprese. L'unica strada gratuita e privata è
**CAPEv2 self-hosted**: il software è open source e gratuito, ma serve un host
con virtualizzazione (KVM) e una VM Windows 10/11, quindi non è a costo zero
di infrastruttura.

Kraken ora ha due modalità:

| `DETONATION_PROVIDER` | Cosa fa | Quando usarlo |
|---|---|---|
| `http` (default) | `POST` multipart a `DETONATION_URL` con `file` + `sha256`; importa il JSON restituito (process_tree, dns_history, iocs, mitre, behavior, verdict, score). | Bridge/worker interno già esistente, o provider esterno con un proprio traduttore. |
| `cape` | Client nativo CAPEv2: invia il file, esegue polling dello stato, scarica il report JSON e lo normalizza nello stesso formato. | Laboratorio CAPEv2 self-hosted sulla rete dell'operatore. |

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
- `--disable-cape` (alias `--disable-detonation`) disabilita la detonazione e
  riporta il provider a `http`; i valori salvati restano nel file env.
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

Campi mappati: `behavior.processes` → `process_tree`; `network.domains` →
`dns_history` e IOC domini; `network.hosts` → IOC IP; `network.http` → IOC
URL; `signatures` + `ttps` → `behavior` e `mitre`; SHA-256 verificato contro
quello del campione. Tutto viene troncato e limitato (max 200 elementi,
4096 byte per voce) prima di essere unito al report statico. La provenienza
diventa `detonation:cape:<task_id>` e il report finale
`static+detonation:cape:<task_id>`.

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
- Le chiamate a CAPEv2 sono state testate con un server HTTP locale simulato
  (`services/kraken/tests/unit/test_detonation_cape.py`, 4 test), con i test
  esistenti di `file_analysis` (6 test) e il 2026-12-20 con un'istanza CAPEv2
  live (Windows 11, snapshot `cape_clean`): `detonate_sample()` ha restituito
  `status=completed`, `provenance=detonation:cape:3`, 4 processi e 7 segnali
  su un batch di test. Evidenza in
  `docs/benchmarks/5.0/raw/cape-live-2026-12-20/`. Resta una verifica di
  laboratorio a VM singola con campioni benefici, non una prova di produzione.
