# Kraken 5.0 — richiesta di modifica per il packaging condiviso (SK-14)

Data: 2026-12-25. Branch: `feat/kraken`. Stato: **richiesta aperta; diff
dell'integratore disponibile su `feat/packaging-ci` e rivisto, manca la
verifica E2E sul pacchetto ricostruito**. Nessun file condiviso è stato
modificato da questa corsia. I fix Kraken-owned `7b62874`, `5f1c309`,
`26cf138`, `0454115`, `a148853`, `ca1965a`, `00cc4e8` sono locali e verificati;
il packaging resta di ownership dell'integratore.

## File condivisi interessati

- `packaging/server/kraken/docker-compose.yml` (compose del pacchetto Kraken)
- `packaging/server/kraken/kraken-env.sh` (env generato dal pacchetto)
- `packaging/windows/server/configure-server.ps1` (env Windows, se S3 è
  supportato anche lì)
- `scripts/tests/test_server_packaging.py` (contratti statici del packaging)
- Documentazione condivisa del bundle, se l'owner la aggiorna

Oggi il compose di sviluppo `services/kraken/docker-compose.yml` passa già
tutte le variabili S3; il compose confezionato no. La prova S3/MinIO reale è
passata sul compose di sviluppo, quindi il gap è solo nel pacchetto.

## Richiesta 1 — pass-through delle variabili S3 nel compose Kraken

In `packaging/server/kraken/docker-compose.yml`, servizio `aegis-kraken`,
dopo la riga `OBJECT_STORE_BACKEND: ${KRAKEN_OBJECT_STORE_BACKEND:-local}`
(circa riga 186), aggiungere:

```yaml
      OBJECT_STORE_S3_BUCKET: ${KRAKEN_OBJECT_STORE_S3_BUCKET:-}
      OBJECT_STORE_S3_PREFIX: ${KRAKEN_OBJECT_STORE_S3_PREFIX:-kraken-samples}
      OBJECT_STORE_S3_ENDPOINT: ${KRAKEN_OBJECT_STORE_S3_ENDPOINT:-}
      OBJECT_STORE_S3_ACCESS_KEY: ${KRAKEN_OBJECT_STORE_S3_ACCESS_KEY:-}
      OBJECT_STORE_S3_SECRET_KEY: ${KRAKEN_OBJECT_STORE_S3_SECRET_KEY:-}
      OBJECT_STORE_S3_REGION: ${KRAKEN_OBJECT_STORE_S3_REGION:-}
      OBJECT_STORE_S3_USE_SSL: ${KRAKEN_OBJECT_STORE_S3_USE_SSL:-true}
```

Mappatura: le variabili del pacchetto sono `KRAKEN_OBJECT_STORE_S3_*` e devono
arrivare all'app come `OBJECT_STORE_S3_*` (come già fa
`KRAKEN_OBJECT_STORE_BACKEND` → `OBJECT_STORE_BACKEND`). I nomi sono quelli
letti da `app/core/config.py` e usati dal probe MinIO:
`OBJECT_STORE_S3_BUCKET`, `_PREFIX`, `_ENDPOINT`, `_ACCESS_KEY`, `_SECRET_KEY`,
`_REGION`, `_USE_SSL`.

In `packaging/server/kraken/kraken-env.sh`, dopo
`KRAKEN_OBJECT_STORE_BACKEND=local`, aggiungere i default vuoti/neutri:

```sh
KRAKEN_OBJECT_STORE_S3_BUCKET=
KRAKEN_OBJECT_STORE_S3_PREFIX=kraken-samples
KRAKEN_OBJECT_STORE_S3_ENDPOINT=
KRAKEN_OBJECT_STORE_S3_ACCESS_KEY=
KRAKEN_OBJECT_STORE_S3_SECRET_KEY=
KRAKEN_OBJECT_STORE_S3_REGION=
KRAKEN_OBJECT_STORE_S3_USE_SSL=true
```

L'app rifiuta `OBJECT_STORE_BACKEND=s3` senza bucket
(`validate_secrets`); il pacchetto deve quindi produrre un errore chiaro se
l'operatore seleziona `s3` senza `KRAKEN_OBJECT_STORE_S3_BUCKET`.

Per il pacchetto Windows: se S3 è in perimetro, aggiungere gli stessi campi in
`packaging/windows/server/configure-server.ps1` vicino a
`KRAKEN_OBJECT_STORE_BACKEND` (righe circa 216 e 404). Se Windows resta
`local`-only, va dichiarato nel README del bundle; il compose Linux non cambia.

## Richiesta 2 — `cap_drop: ALL` per il servizio RDP

In `packaging/server/kraken/docker-compose.yml`, servizio `aegis-kraken-rdp`,
aggiungere sotto `security_opt: - no-new-privileges:true`:

```yaml
    cap_drop:
      - ALL
```

Nota di verifica obbligatoria: il container RDP esegue xrdp come root e avvia
sessioni utente decoy; dopo il cambio va rieseguito il probe isolato
`scripts/k3_rdp_live_probe.py` sull'immagine costruita dallo stesso commit. Se
xrdp non riesce più a cambiare utente o a creare la sessione, aggiungere solo
le capacità minime necessarie con `cap_add` (candidati da verificare:
`SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`) e registrare l'evidenza.
Non lasciare il servizio senza `cap_drop: ALL`.

## Test e verifica richiesti all'integratore

1. Aggiungere a `scripts/tests/test_server_packaging.py` (o a un test dedicato)
   controlli statici che caricano il YAML e verificano:
   - tutte e sette le chiavi `OBJECT_STORE_S3_*` presenti nell'ambiente di
     `aegis-kraken` con il mapping `KRAKEN_OBJECT_STORE_S3_*`;
   - `aegis-kraken-rdp.cap_drop == ["ALL"]`;
   - parità con `services/kraken/docker-compose.yml` per le variabili S3.
   Comando: `pytest scripts/tests/test_server_packaging.py -q --no-cov`.
2. Rendere il compose con valori S3 fittizi e verificare il rendering:
   `docker compose --env-file <env.test> -f packaging/server/kraken/docker-compose.yml config -q`.
3. Su host disposable con root/systemd/Docker: clean install del pacchetto,
   avvio, configurazione `KRAKEN_OBJECT_STORE_BACKEND=s3` verso MinIO isolato,
   upload/analisi/delete/retention; poi RDP live probe con l'immagine del
   pacchetto; infine upgrade e uninstall. Questi test restano agenti dei gate
   clean install/join in `docs/KRAKEN_CLAIM_MATRIX.md` §7 e non sono
   eseguibili finché non esiste il target pulito.

## Criterio di chiusura SK-14

- Modifica applicata da chi ha l'ownership del packaging, con i test statici
  verdi e il compose reso valido.
- Clean install/upgrade/uninstall e RDP live verificati su target disposable.
- Aggiornare `docs/SECURITY_REVIEW_KRAKEN_5.0.md` SK-14 e
  `docs/KRAKEN_CLAIM_MATRIX.md`; solo allora SK-14 può passare a chiuso.

## Review del diff integratore (`feat/packaging-ci`)

Revisione read-only del diff disponibile, senza modificare il branch né file
condivisi:

- `0333aa0` (`fix(packaging): pass Kraken S3 env and drop RDP capabilities`):
  aggiunge in `packaging/server/kraken/docker-compose.yml` esattamente le 7 env
  `OBJECT_STORE_S3_*` con mapping `${KRAKEN_OBJECT_STORE_S3_*}` e default
  coerenti, i default in `kraken-env.sh` (6 vuoti/neutri + `USE_SSL=true`) e la
  documentazione in `packaging/server/kraken/README.md`; per il servizio RDP
  aggiunge `cap_drop: ALL` e `cap_add: CHOWN, DAC_OVERRIDE, FOWNER, KILL,
  SETGID, SETUID`.
- `28a92a9` (`test(packaging): add static and functional lane contracts`):
  aggiunge `scripts/tests/test_packaging_ci_contracts.py` con controlli statici
  sul mapping env/README/RDP e altri contratti di packaging.
- Esito review: il mapping coincide con i nomi e i default letti da
  `services/kraken/app/core/config.py` (sotto); l'allowlist RDP è quella
  richiesta. Prove riportate dall'integratore: container RDP con allowlist
  resta up, `xrdp` ascolta, `xrdp-sesman` avvia, `xrdp-sesrun` crea sessione.
- **Non verificato / da completare**: login completo Xorg/XFCE con il commit
  (l'immagine locale non aveva Xorg ed è stata usata senza ricostruzione dal
  commit); round-trip S3 reale sul pacchetto; clean
  install/upgrade/uninstall; esecuzione dei nuovi test sul branch/merge.

## Handoff per l'integratore (nomi letti dal codice Kraken)

Nomi effettivamente letti da `app/core/config.py` (Pydantic settings,
`OBJECT_STORE_BACKEND=s3` richiede `OBJECT_STORE_S3_BUCKET`, altrimenti
`validate_secrets` rifiuta l'avvio):

| Variabile pacchetto (Compose) | Variabile app (container) | Default |
|---|---|---|
| `KRAKEN_OBJECT_STORE_S3_BUCKET` | `OBJECT_STORE_S3_BUCKET` | `""` (obbligatoria con backend `s3`) |
| `KRAKEN_OBJECT_STORE_S3_PREFIX` | `OBJECT_STORE_S3_PREFIX` | `kraken-samples` |
| `KRAKEN_OBJECT_STORE_S3_ENDPOINT` | `OBJECT_STORE_S3_ENDPOINT` | `""` |
| `KRAKEN_OBJECT_STORE_S3_ACCESS_KEY` | `OBJECT_STORE_S3_ACCESS_KEY` | `""` |
| `KRAKEN_OBJECT_STORE_S3_SECRET_KEY` | `OBJECT_STORE_S3_SECRET_KEY` | `""` (segreto, non loggare) |
| `KRAKEN_OBJECT_STORE_S3_REGION` | `OBJECT_STORE_S3_REGION` | `""` |
| `KRAKEN_OBJECT_STORE_S3_USE_SSL` | `OBJECT_STORE_S3_USE_SSL` | `true` (bool) |

Azioni richieste all'integratore per chiudere SK-14:

1. Eseguire `docker compose --env-file <env-test> -f
   packaging/server/kraken/docker-compose.yml config -q` con valori S3
   fittizi e verificare che il container `aegis-kraken` riceva tutte le 7
   variabili `OBJECT_STORE_S3_*` (valori fittizi, nessun segreto reale).
2. Su target Linux disposable con package/immagine ricostruiti dallo stesso
   commit, con backend `local` e poi `s3` verso MinIO disposable: clean
   install, upload/analisi/delete verificato/retention, `GET /ops/storage`
   con `backend=s3` e `used_bytes` coerente, oggetto assente dopo delete.
3. Eseguire il login RDP completo con FreeRDP3 e sessione Xorg/XFCE sul
   container RDP del pacchetto (non solo `xrdp-sesman`/`xrdp-sesrun`),
   verificando eventi in DB/API e assenza password.
4. Eseguire upgrade e uninstall/rollback sul target pulito e allegare esiti;
   eseguire `pytest scripts/tests/test_packaging_ci_contracts.py
   scripts/tests/test_server_packaging.py -q --no-cov`.
5. Solo con queste prove verdi aggiornare SK-14 e la matrice claim; fino ad
   allora SK-14 resta aperto e Kraken non è GA-ready.
