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
