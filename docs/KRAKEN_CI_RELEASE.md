# Kraken 5.0 — CI, freeze e release gate (K8)

Data: 2026-12-26. Branch `feat/kraken`. Questo documento elenca i gate
eseguibili in locale e quelli ancora aperti. Kraken **non è dichiarato
GA-ready**: restano gate obbligatori non dimostrati (vedi §4).

## Gate locali (`services/kraken/scripts/ci_check.sh`)

Comando: `PYTHON_BIN=/path/to/python bash scripts/ci_check.sh`. Il file
condiviso di CI (`.github/workflows` o `.gitlab-ci.yml` di root) **non è
stato modificato**: è un contratto di suite e va coordinato con l'owner CI.
Lo script locale esegue gli stessi job del workflow proposto:

| Job | Comando | Esito 2026-12-26 |
|---|---|---|
| Python compileall | `python -m compileall -q app honeypot scripts activation` | pass |
| Sintassi JS/CJS | `node --check app/static/js/*.js scripts/*.cjs` | pass |
| Secret scan | `python scripts/secret_scan.py` (184 file tracciati, esclusi test/docs/.env.example) | pass, 0 finding |
| Unit test | `pytest tests/unit -q --no-cov` | pass (330 passed, 2 skipped, 60,10 s; +7 test 2026-12-26 pomeridiano: lab containment 5, backup compose 1, backup helper secret 1; passaggio precedente 323) |
| Integration test | `pytest tests/integration -q --no-cov` | pass (55 passed, 15,93 s) |
| Migrazioni | test unit su SQLite (`test_migrations.py`, `test_sensor_telemetry_k3.py`) + prova reale Postgres 0001→0009→0008→0009 (`scripts/k2_real_integration.py`) | pass |
| Compose config | `docker compose --env-file .env.example -f docker-compose.yml config -q` con env dummy (POSTGRES/REDIS/GRAFANA password, SECRET_KEY, INTERNAL_API_KEY, SANDBOX_BROKER_TOKEN) | pass; render con env S3 fittizie verificato: `kraken_backup` riceve `OBJECT_STORE_BACKEND` e le 7 `OBJECT_STORE_S3_*` (`test_compose_exposure.py` 4 passed) |
| Dependency audit | `python -m pip_audit -r requirements.txt --progress-spinner off` | **fail: 1 finding aperto** (vedi §2; riverificato 2026-12-26: invariato) |
| SBOM | `python scripts/generate_sbom.py build/kraken-sbom.json` (CycloneDX 1.5) | pass, 33 componenti |
| Lab containment | `pytest tests/unit/test_lab_wave7.py -q --no-cov` | pass (23 test: schema/template, path traversal, cap connessioni/TTL, HTTP head timeout/trickle, XSS escape, stop/reset, isolamento dichiarato, outbox; dettagli `docs/KRAKEN_LAB.md`) |
| Backup/restore | `python scripts/k6_backup_restore_drill.py` (Postgres 16 reale + MinIO isolato, GPG) | pass (rerun 2026-12-26 `kraken-k6drill-b52d046f-*`: 4 archivi DB 4.299/config 395/storage 270/S3 565 B, backup 16,994 s, restore 11,844 s, oggetto S3 27 B con SHA-256 e riga DB, `secrets_in_logs=false`, cleanup pulito, stack 22→22, immagine MinIO rimossa; run precedente 14,753/11,036 s; vedi `docs/KRAKEN_BACKUP_RESTORE.md`) |
| Backup S3 helper | `pytest tests/unit/test_object_store_backup.py -q --no-cov` + `docker build -f Dockerfile.backup` e `import boto3` | pass (10 unit test con fake S3: export paginato, manifest/checksum, round-trip, tamper, path/prefisso/bucket errati, head size, env/secret, errore client inatteso senza credenziali nei log; immagine backup Alpine costruita, boto3 1.28.12 e helper eseguibile, immagine rimossa) |
| Browser smoke | `python scripts/k5_browser_smoke.py` (Edge headless + Playwright, Postgres/Redis reali) | pass, 10 check (rerun 2026-12-26: report C++ con verdict esplicito, 0 errori console/pagina, cleanup pulito, stack 22→22; vedi `docs/KRAKEN_REAL_INTEGRATION.md`) |
| S3/MinIO reale | `python scripts/k2_s3_real_integration.py` (MinIO isolato) | pass (rerun 2026-12-26 exit 0: upload 172 B, analisi `complete`/`no_indicators_in_declared_checks`, delete verificato, retention job+oggetto, MinIO fermo upload 503 in 6,183 s e health/ingest 200/201, `shared_stack` 22→22, cleanup pulito; immagine MinIO rimossa dopo le prove) |
| RDP live | `python scripts/k3_rdp_live_probe.py` (xrdp ricostruito + FreeRDP3 + API) | pass (rerun audit 2026-12-25: 5 eventi RDP in DB/API, `credential_success=true` persistito, password assenti, `images_removed=true`, cleanup pulito; non rieseguito il 2026-12-26, nessuna modifica RDP) |
| Benchmark | `python scripts/benchmark_kraken.py` | non rieseguito il 2026-12-26; run post-fix `f1da2eb`: idle p95 8,25 ms/RSS 139,30 MB; steady 39,90 rps 0 errori p95 148,11 ms; burst 120 richieste 0 errori; recovery 19,90 rps 0 errori p95 113,28 ms; 4/4 analisi sequenziali + 4/4 upload concorrenti (limit 2, wall 0,285 s, 0 errori); cleanup pulito, `shared_stack` 24→24 |
| Nginx sintassi | `docker run --rm nginx:1.27-alpine nginx -t` con cert dummy e `proxy_request_buffering off` | pass (container disposable rimosso) |
| Contratti packaging (read-only) | `sh -n` su 8 script Kraken + parse YAML compose packaging + `pytest scripts/tests/test_server_packaging.py` | pass (8 script ok, YAML 9 servizi valido, 17 test condivisi pass); diff integratore `feat/packaging-ci` (`0333aa0` S3 env e RDP `cap_drop: ALL`, `28a92a9` test) rivisto: mapping coincide con `config.py`, restano da verificare E2E pacchetto/S3 reale, login completo Xorg/XFCE e clean install/upgrade/uninstall; handoff in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, file condivisi non modificati da questa corsia; SK-14 aperto |

`SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` esegue tutto tranne l'audit
dipendenze; non maschera il finding: la CI di release deve fallire finché il
finding non è risolto o formalmente accettato con motivazione. Esecuzione
2026-12-26 sul codice `b57dca7`: exit 0, secret scan 184 file 0 finding, unit
330 passed/2 skipped (60,10 s), integration 55 passed (15,93 s), compose
config, SBOM 33 componenti; `bash scripts/ws_check.sh d` → docs-links ok;
`git diff --check` exit 0. `pip_audit -r requirements.txt` resta exit 1 solo
Pillow 13.0.0; `pip check` → `No broken requirements found`.

Compatibilità Python 3.11: l'immagine di produzione usa Python 3.11 e
valuta le annotazioni alla definizione; `app/core/metrics.py` usava
`Optional[float]` senza import (visibile solo su Python 3.11, mascherato da
Python 3.15). Corretto in `f5af8e6`; verificato con import di `app.main` in
container Python 3.11.18 e con il test unitario
`test_metrics_runtime_compat.py` (`get_type_hints`).

`scripts/secret_scan.py` cerca chiavi private PEM, token AWS/GitHub/Slack e
assegnazioni letterali di segreti (>= 20 caratteri) in codice tracciato
Kraken, con allowlist per marker dummy/test; stampa solo file:riga:regola.

## Finding aperto dipendenze

`pip_audit -r requirements.txt --progress-spinner off` (pip-audit 2.10.1, run
2026-12-26, exit 1; stesso finding; `pip index versions pillow` LATEST
13.0.0, JSON PyPI 13.1.0 HTTP 404; OSV/GitHub
`GHSA-rr9w-vmjp-9cg9` verificato 2026-12-26: pubblicato
2026-12-22T00:26:04Z, `last_affected 13.0.0`, `Patched versions None`,
CWE-190, CVSS v4 `AV:L/AC:H/AT:P/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`,
severità moderate):

- pacchetto: `pillow 13.0.0`; `Fix Versions` vuoto. Advisory
  `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940`, severità GHSA **moderate**,
  OSV/GitHub pubblicata il 2026-12-22T00:26:04Z (CWE-190, SIGFPE in
  `ImageMath`).
- introduzione e versioni affette: il range CVE è `0 < 13.1.0`, quindi tutte
  le versioni fino alla 13.0.0 sono affette. La 13.1.0 è la versione
  corretta dichiarata dall'advisory, ma al 2026-12-26 **non è pubblicata su
  PyPI**: `pip index versions pillow` riporta `LATEST: 13.0.0`, versioni
  disponibili solo fino a 13.0.0/12.3.0 e nessun file 13.1.0. L'advisory
  GitHub verificato il 2026-12-25 riporta `Affected versions <= 13.0.0` e
  `Patched versions None`; fix upstream: PR
  `python-pillow/Pillow#10641`, commit `f1d7ae17`, mergiato il 2026-11-27.
- catena di dipendenza: `requirements.txt` fissa `reportlab==4.2.0`, che
  richiede `pillow>=9.0.0`; anche `reportlab 5.2.0` richiede
  `pillow>=13.0.0`. Nel venv locale sono installati `reportlab 5.1.0` e
  `pillow 13.0.0`. Non esiste una versione installabile che corregga il
  finding: 13.1.0 non è scaricabile, il downgrade a 12.x resta nel range
  affetto e rimuovere `reportlab` eliminerebbe la generazione PDF.
- uso effettivo: il codice Kraken (`app/`, `honeypot/`, `broker/`,
  `activation/`, `rdp/`) non importa direttamente `PIL`, `Image`, `ImageMath`
  e non decodifica TIFF; `reportlab` è usato solo per generare PDF testuali
  (`app/services/report.py`, `app/services/report_pro.py`). **Pillow non è
  assente dal processo**: il wheel `reportlab==4.2.0` dichiara
  `Requires-Dist: pillow >=9.0.0` e `reportlab/lib/utils.py` esegue
  `from PIL import Image`; importare `reportlab.platypus` carica `PIL` e
  `PIL.Image` (verificato sul wheel 4.2.0 e nel venv locale con reportlab
  5.1.0), mentre `PIL.ImageMath` non viene caricato. Nessun input Kraken
  espone immagini/TIFF e `ImageMath` non è chiamato; la mitigazione temporanea
  limita l'esposizione ma non rende sicura la dipendenza, il gate resta FAIL.
- impatto: SIGFPE / CWE-190 (overflow intero) in `ImageMath` `DIV_I`/`MOD_I`
  con `INT32_MIN / -1` o `% -1` su TIFF mode `I` craftato; può causare il
  crash del processo che esegue `ImageMath`.
- disposizione: **rischio residuo aperto e audit rosso**. Non nascondere né
  sopprimere il finding. Condizione esatta di chiusura: pubblicazione di
  `pillow>=13.1.0` (o versione successiva corretta) su PyPI con wheel
  compatibile con Python 3.11, aggiornamento di `requirements.txt` con pin
  installabile (verifica compatibilità con `reportlab==4.2.0`, che richiede
  `pillow>=9.0.0`), rebuild ambiente/container, rigenerazione SBOM,
  `pip_audit -r requirements.txt --progress-spinner off` exit 0 e test unit/
  integration verdi. In assenza della release, se la GA deve avvenire prima,
  serve un'accettazione formale del rischio firmata dal proprietario, non un
  silenziamento in CI.

## Workflow CI proposto (da coordinare, non applicato)

Il proprietario del file CI condiviso può aggiungere un job Kraken isolato;
bozza da adattare ai runner esistenti:

```yaml
kraken-ci:
  stage: test
  image: python:3.12-slim
  services:
    - name: postgres:16-alpine
      alias: postgres
    - name: redis:7-alpine
      alias: redis
  variables:
    DATABASE_URL: "postgresql+asyncpg://kraken:ci@postgres:5432/krakendb"
    REDIS_URL: "redis://redis:6379/0"
    DEBUG: "true"
    SECRET_KEY: "ci-dummy-secret-key-32-characters-minimum"
    INTERNAL_API_KEY: "ci-dummy-internal-key-32-characters"
    SANDBOX_BROKER_TOKEN: "ci-dummy-broker-token-32-characters-minimum"
  before_script:
    - cd services/kraken
    - pip install -r requirements.txt pip-audit cyclonedx-python-lib
  script:
    - python -m compileall -q app honeypot scripts activation
    - for f in app/static/js/*.js scripts/*.cjs; do node --check "$f"; done
    - python scripts/secret_scan.py
    - python -m pytest tests/unit -q --no-cov
    - python -m pytest tests/integration -q --no-cov
    - python scripts/generate_sbom.py build/kraken-sbom.json
    - python -m pip_audit -r requirements.txt
  artifacts:
    paths: [services/kraken/build/kraken-sbom.json]
```

Gate reali con Docker (Postgres/Redis isolati, drill backup/restore,
browser smoke con Edge/Playwright) richiedono un runner con Docker e browser:
vanno eseguiti su smoke disposable o job dedicato, non sul runner Python
semplice qui sopra.

## Freeze, security review e gate GA

- Revisione di sicurezza: aggiornata in `docs/SECURITY_REVIEW_KRAKEN_5.0.md`
  §10 con delta 2026-12-25 (K1–K8) e aggiornamento 2026-12-26 (SK-23
  plugin, SK-24 native lab, SK-25 preflight VM, backup S3). È revisione
  interna sul tree di lavoro, non certificazione indipendente: la security
  review indipendente sul tree congelato resta da fare.
- Nessun push, merge, tag o deploy eseguito; branch locale `feat/kraken`.
- Verificati e non più blocker: S3/MinIO reale (upload/delete/retention/
  failure isolation, rerun 2026-12-26), backup/restore DB+config+storage+S3
  con MinIO reale (2026-12-26), RDP live (xrdp ricostruito + FreeRDP3 +
  eventi in API/DB senza password), browser smoke 10 check (rerun 2026-12-26),
  import Python 3.11; hardening plugin id, preflight VM onesto, native lab
  caps/TTL/riconciliazione e contratto coverage statico sono coperti da test
  unitari/API locali.
- Gate GA non dimostrati: clean install/upgrade/uninstall su target puliti
  Windows/Linux; install suite e join Aegis-first→Kraken; E2E suite
  standalone+integrata con SSO reale, failure isolation e cockpit Aegis;
  screen reader reale; restore su host diverso; K3b/K4b/VM; CAPE; K8s/HA e
  Compose containerizzato definitivo; audit dipendenze pulito (pillow
  13.0.0, 13.1.0 non pubblicata); security review indipendente sul tree
  congelato; workflow CI condiviso.
- Verifica di esecutibilità dei gate: host Windows con stack condiviso attivo
  (non toccabile); WSL Ubuntu ha `qemu-system-x86_64`/`virsh`/`dpkg-deb` ma
  niente `/dev/kvm`, niente immagini libvirt, niente CAPE, `sudo -n` richiede
  password e Docker non è disponibile; host `kubectl` senza contesto, niente
  `kind`/`minikube`/`helm`, nessun host indipendente; `Narrator.exe` presente
  ma nessuna sessione screen reader reale automatizzata. Servono un host
  disposable con root/systemd/Docker per clean install/join, uno stack suite
  isolato con browser/SSO per E2E, un cluster/più host per K8s/HA e una
  sessione assistiva reale per lo screen reader. Dettaglio in
  `docs/KRAKEN_CLAIM_MATRIX.md` §6.
- Pacchetti (`packaging/server/...`) e file condivisi di suite/CI fuori dal
  perimetro modificato in questa sessione. Packaging statico verificato
  (script `sh -n`, YAML, 17 test condivisi, read-only); la richiesta precisa
  per il pass-through delle variabili S3 nel compose Kraken confezionato e
  `cap_drop: ALL` per il servizio RDP è in
  `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md` (SK-14 resta aperto finché l'owner
  del packaging non applica la modifica e non esegue i test su host pulito).
- Fix Kraken-owned di questo passaggio: `7b62874` (limiti body/rate upload),
  `5f1c309` (limite concorrenza analisi), `26cf138` (cleanup upload su
  cancellazione e oggetti orfani local/S3), `0454115` (multipart dopo auth e
  rate limit, body limit e nginx streaming), `a148853` (executor bounded e
  update condizionali delete race), `ca1965a` (Redis fail-closed), `00cc4e8`
  (boundary path locali), `98d956d` (test cleanup/orfani), `f1da2eb`
  (benchmark upload concorrenti). Test mirati 89 passed; suite 301 passed/2
  skipped e integration 55 passed; secret scan 183 file 0 finding;
  `nginx -t` disposable OK; `pip_audit` resta exit 1 solo Pillow 13.0.0.
- Fix Kraken-owned 2026-12-26 pomeridiano (`4bc30f5`, `ab68c66`, `b57dca7`):
  contenimento lab (HTTP head deadline 3 s contro trickle, testa incompleta =
  `tcp_probe` senza risposta, HTML escape, template allowlist, `isolation`
  esplicito in `/lab/templates`/`/lab/status`, stop/reset), profili VM spiegati
  in `/ops/analysis-capabilities` (`managed_vm_profiles`, motivo e nessun
  fallback) e UI `#analysis-managed-vm`, Compose dev `kraken_backup` con
  `OBJECT_STORE_*` e K6 con controllo segreti nei log. Il compose confezionato
  attende il pass-through backup dall'owner Packaging/CI
  (`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`).
- Fix Kraken-owned 2026-12-26 (commit `5690d34`, `1d39d97`, `9d866d4`,
  `ef86a82`, `92ddd8e`, `8146dde`, docs `52698c3`): preflight VM
  `runtime_implemented=false` e read-only, allowlist plugin id/path,
  capabilities coverage statico + `.cpp` vuoto `unsupported`, backup/restore
  S3 cifrato con manifest/checksum e `Dockerfile.backup` Python/boto3, native
  lab cap connessioni/TTL/riconciliazione, handoff Frontend in
  `docs/KRAKEN_FRONTEND_HANDOFF.md` (nessun file Frontend copiato). Evidenza
  2026-12-26: unit 323 passed/2 skipped, integration 55 passed, secret scan
  184 file 0 finding, K2 reale e K2 S3 exit 0, K6 con MinIO exit 0, K5 browser
  smoke 10 check, `Dockerfile.backup` build ok, stack condiviso 22→22 e
  cleanup pulito; MinIO rimosso. Non chiudono i gate esterni; Kraken resta
  non GA-ready.
