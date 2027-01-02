# Kraken 5.0 — richiesta di modifica per il packaging condiviso (SK-14)

Data: 2026-12-26; aggiornato 2026-12-30. Branch: `5.0/par-kraken-analysis`.
Stato: **richieste 1–4 applicate lato repository nella corsia Kraken**
(compose confezionato con S3 app+backup, RDP `cap_drop: ALL`, servizio
`aegis-kraken-backup`, passphrase `postinst`, mount status read-only `0640`/GID,
`Dockerfile.backup` compatibile classic builder, finestra Windows standalone S3,
test statici e `docker-compose config -q`); **restano gate esterni**: clean
install/upgrade/uninstall su target pulito, round-trip S3/MinIO e login completo
Xorg/XFCE sul pacchetto ricostruito. I fix Kraken-owned precedenti restano
locali e verificati; il packaging resta di ownership condivisa per merge/release.

## File condivisi interessati

- `packaging/server/kraken/docker-compose.yml` (compose del pacchetto Kraken)
- `packaging/server/kraken/kraken-env.sh` (env generato dal pacchetto)
- `packaging/windows/server/configure-server.ps1` (env Windows, se S3 è
  supportato anche lì)
- `scripts/tests/test_server_packaging.py` (contratti statici del packaging)
- Documentazione condivisa del bundle, se l'owner la aggiorna

Il compose di sviluppo `services/kraken/docker-compose.yml` passa già tutte le
variabili S3 al servizio API e, dal commit `b57dca7`, anche al servizio
`kraken_backup` (test in `tests/unit/test_compose_exposure.py`, `docker compose
config` verificato con env S3 fittizie). Il compose confezionato no: il gap di
pass-through resta nel pacchetto, per API e backup. La prova S3/MinIO reale e
il drill K6 sono passati sul compose di sviluppo con MinIO disposable, quindi
il gap è solo nel pacchetto.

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

## Richiesta 2 — pass-through S3 al servizio `kraken_backup` nel compose confezionato

Nel compose confezionato `packaging/server/kraken/docker-compose.yml`, il
servizio backup (nome da verificare nel file: `aegis-kraken-backup` o simile)
deve ricevere, con lo stesso mapping dell'app:

```yaml
      OBJECT_STORE_BACKEND: ${KRAKEN_OBJECT_STORE_BACKEND:-local}
      OBJECT_STORE_S3_BUCKET: ${KRAKEN_OBJECT_STORE_S3_BUCKET:-}
      OBJECT_STORE_S3_PREFIX: ${KRAKEN_OBJECT_STORE_S3_PREFIX:-kraken-samples}
      OBJECT_STORE_S3_ENDPOINT: ${KRAKEN_OBJECT_STORE_S3_ENDPOINT:-}
      OBJECT_STORE_S3_ACCESS_KEY: ${KRAKEN_OBJECT_STORE_S3_ACCESS_KEY:-}
      OBJECT_STORE_S3_SECRET_KEY: ${KRAKEN_OBJECT_STORE_S3_SECRET_KEY:-}
      OBJECT_STORE_S3_REGION: ${KRAKEN_OBJECT_STORE_S3_REGION:-}
      OBJECT_STORE_S3_USE_SSL: ${KRAKEN_OBJECT_STORE_S3_USE_SSL:-true}
```

Il backup usa le stesse variabili dell'app, con `OBJECT_STORE_S3_PREFIX` non
vuoto (prefisso vuoto rifiutato) e `OBJECT_STORE_BACKEND=s3`. Senza questo
pass-through il servizio backup del pacchetto salta o fallisce il backup S3
anche quando l'app è configurata con S3. Il `Dockerfile.backup` Kraken-owned
include già `python3`, `py3-boto3`, `object_store_backup.py` e
`backup_status.py`.

Test d'accettazione richiesti: test statico sul compose confezionato che
verifichi le otto variabili nel servizio backup (parità con
`services/kraken/docker-compose.yml`); `docker compose config` con env S3
fittizie; sul target disposable con MinIO isolato, backup e restore
(`--files kraken_s3_<ts>.tar.gz.gpg`) con verifica dell'oggetto ripristinato,
sidecar `.sha256` con solo basename portabile e assenza di segreti nei
log/archivi; verificare anche il cron giornaliero 02:00 in `Dockerfile.backup`
e il restore cross-host su secondo stack/host fresco (prima distruzione del
primo, credenziali diverse, bucket vuoto) con RPO target ≤24 h documentato.
La configurazione e gli acceptance criteria completi per clean install, join
e E2E suite sono in `docs/KRAKEN_CI_RELEASE.md` §Integrazione futura.

## Richiesta 3 — `cap_drop: ALL` per il servizio RDP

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

## Richiesta 4 — stato backup/RPO leggibile dall'API e helper nel pacchetto

Il backend Kraken espone `GET /api/v1/ops/backup-status` (`ops:read`) che
legge `BACKUP_STATUS_FILE` (default `/backups/kraken_backup_status.json`).
Perché il segnale funzioni nel pacchetto serve che l'owner Packaging/CI:

- includa `scripts/backup_status.py` nell'immagine del servizio backup del
  pacchetto (il `Dockerfile.backup` Kraken-owned aggiornato lo copia già; se il
  pacchetto costruisce da un Dockerfile/contesto separato, va aggiunto lì);
- renda leggibile lo status file al container API senza indebolire i permessi:
  `backup_status.py` scrive `0600` in rename atomico e il file contiene solo
  nomi archivi, SHA-256, timestamp, stage/codice errore e copertura, non
  segreti. Usare un mount read-only del volume/directory backup con UID/GID
  allineati o un permesso di gruppo `0640` gestito dal packaging (non
  world-readable), e impostare `BACKUP_STATUS_FILE` allo stesso path in
  backup e API se diverso dal default;
- passi `BACKUP_RPO_SECONDS` (default 86400) al servizio backup e,
  opzionalmente, all'API se si vuole lo stesso target nella risposta; il
  cron `0 2 * * *` va mantenuto come da `Dockerfile.backup`;
- aggiunga un test statico sul compose confezionato che verifichi il mount
  read-only dello status file (o il path condiviso) e l'env, più una prova E2E
  sul target disposable: dopo un backup del servizio, l'endpoint restituisce
  `state=ok`/`alert=false` con copertura DB/config/storage/S3; con stato
  mancante o simulato scaduto/fallito restituisce `alert=true` e motivo
  esplicito; nessun segreto nello status o nei log. L'assenza del mount non
  deve essere mascherata: oggi l'API risponde `never_run`/allarme, che resta
  un segnale onesto ma non dimostra il backup del pacchetto.

## Test e verifica richiesti all'integratore

1. Aggiungere a `scripts/tests/test_server_packaging.py` (o a un test dedicato)
   controlli statici che caricano il YAML e verificano:
   - tutte e sette le chiavi `OBJECT_STORE_S3_*` (e `OBJECT_STORE_BACKEND`)
     presenti nell'ambiente di `aegis-kraken` con il mapping
     `KRAKEN_OBJECT_STORE_S3_*`;
   - stesse variabili presenti nel servizio `kraken_backup` del compose
     confezionato (parità con `services/kraken/docker-compose.yml`);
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

- Modifica applicata da chi ha l'ownership del packaging (incluso il
  pass-through S3 al servizio backup), con i test statici verdi e il compose
  reso valido.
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
- **Non verificato / da completare**: pass-through `OBJECT_STORE_*` al
  servizio backup nel compose confezionato (richiesta 2 sopra); login completo
  Xorg/XFCE con il commit (l'immagine locale non aveva Xorg ed è stata usata
  senza ricostruzione dal commit); round-trip S3 reale sul pacchetto; clean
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
   fittizi e verificare che i container `aegis-kraken` e del servizio backup
   ricevano tutte le variabili `OBJECT_STORE_*` attese (valori fittizi,
   nessun segreto reale).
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

## Aggiornamento 2026-12-30 — richieste applicate lato repository

- **Richiesta 1 (S3 app):** `packaging/server/kraken/docker-compose.yml` passa
  già le 7 variabili `KRAKEN_OBJECT_STORE_S3_*` → `OBJECT_STORE_S3_*`;
  `kraken-env.sh` le genera; `configure-server.ps1` le scrive per Kraken
  standalone Windows (`KRAKEN_OBJECT_STORE_BACKEND` incluso; la suite mantiene
  il backend locale). `README.md` documenta il supporto Windows standalone.
- **Richiesta 2 (S3 backup):** aggiunto il servizio `aegis-kraken-backup` con
  le stesse 8 variabili `OBJECT_STORE_*`, `BACKUP_RETENTION_DAYS`,
  `BACKUP_RPO_SECONDS`, `BACKUP_SCHEDULE`, passphrase read-only, volume
  `kraken_backup_data`, dipendenze DB/Redis/init. Test di parità in
  `scripts/tests/test_packaging_ci_contracts.py`.
- **Richiesta 3 (RDP):** `cap_drop: ALL` + allowlist capacità già presente e
  coperta da test statico; probe RDP live/Xorg completo resta gate esterno.
- **Richiesta 4 (status backup/RPO):** `backup_status.py` supporta
  `BACKUP_STATUS_FILE_MODE` (solo `0600`/`0640`, fallback `0600`) e
  `BACKUP_STATUS_GROUP_GID`; il compose confezionato monta il volume backup
  read-only in `aegis-kraken` a `/backups`, imposta `BACKUP_STATUS_FILE` e
  `BACKUP_RPO_SECONDS` in API e backup, e `postinst` genera una passphrase
  `0400` una tantum in `/opt/aegis/kraken/secrets/backup_passphrase`. Evidenza
  reale container: file `640 0:1000`, letto dall'UID API `1000` in read-only
  (`docs/benchmarks/5.0/raw/kraken-backup-status-permissions-2026-12-30.txt`).
- **Dockerfile.backup:** rimosso l'heredoc `COPY <<'CRON'` (non supportato dal
  classic builder senza BuildKit/buildx) e sostituito con `RUN printf` dello
  stesso cron `0 2 * * *`; build classic verificata su WSL2.
- **Verifica:** `pytest scripts/tests/test_packaging_ci_contracts.py -q` 9
  passed; `docker-compose config -q` (base e overlay `native-vm`) valido con env
  fittizie; `postinst` `bash -n` ok; compose dev aggiornato con mount status
  read-only/GID; `Dockerfile.backup` costruito e provato in container.
- **Ancora esterno:** clean install/upgrade/uninstall su host pulito,
  round-trip S3/MinIO sul pacchetto, login Xorg/XFCE con RDP, firma/rollback e
  RPO produttivo misurato. Questi restano in `KRAKEN_CLAIM_MATRIX.md` §7.
