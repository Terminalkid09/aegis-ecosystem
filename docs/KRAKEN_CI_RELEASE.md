# Kraken 5.0 — CI, freeze e release gate (K8)

Data: 2026-12-25. Branch `feat/kraken`. Questo documento elenca i gate
eseguibili in locale e quelli ancora aperti. Kraken **non è dichiarato
GA-ready**: restano gate obbligatori non dimostrati (vedi §4).

## Gate locali (`services/kraken/scripts/ci_check.sh`)

Comando: `PYTHON_BIN=/path/to/python bash scripts/ci_check.sh`. Il file
condiviso di CI (`.github/workflows` o `.gitlab-ci.yml` di root) **non è
stato modificato**: è un contratto di suite e va coordinato con l'owner CI.
Lo script locale esegue gli stessi job del workflow proposto:

| Job | Comando | Esito 2026-12-25 |
|---|---|---|
| Python compileall | `python -m compileall -q app honeypot scripts activation` | pass |
| Sintassi JS/CJS | `node --check app/static/js/*.js scripts/*.cjs` | pass |
| Secret scan | `python scripts/secret_scan.py` (171 file tracciati, esclusi test/docs/.env.example) | pass, 0 finding |
| Unit test | `pytest tests/unit -q --no-cov` | pass (253 passed, 2 skipped) |
| Integration test | `pytest tests/integration -q --no-cov` | pass (55 passed) |
| Migrazioni | test unit su SQLite (`test_migrations.py`, `test_sensor_telemetry_k3.py`) + prova reale Postgres 0001→0009→0008→0009 (`scripts/k2_real_integration.py`) | pass |
| Compose config | `docker compose --env-file .env.example -f docker-compose.yml config -q` con env dummy (POSTGRES/REDIS/GRAFANA password, SECRET_KEY, INTERNAL_API_KEY, SANDBOX_BROKER_TOKEN) | pass |
| Dependency audit | `python -m pip_audit -r requirements.txt --progress-spinner off` | **fail: 1 finding aperto** (vedi §2) |
| SBOM | `python scripts/generate_sbom.py build/kraken-sbom.json` (CycloneDX 1.5) | pass, 33 componenti |
| Backup/restore | `python scripts/k6_backup_restore_drill.py` (Postgres 16 reale, GPG) | pass (vedi `docs/KRAKEN_BACKUP_RESTORE.md`) |
| Browser smoke | `python scripts/k5_browser_smoke.py` (Edge headless + Playwright, Postgres/Redis reali) | pass (vedi `docs/KRAKEN_REAL_INTEGRATION.md`) |
| Benchmark | `python scripts/benchmark_kraken.py` | pass (vedi `docs/KRAKEN_BENCHMARK.md`) |

`SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` esegue tutto tranne l'audit
dipendenze; non maschera il finding: la CI di release deve fallire finché il
finding non è risolto o formalmente accettato con motivazione.

`scripts/secret_scan.py` cerca chiavi private PEM, token AWS/GitHub/Slack e
assegnazioni letterali di segreti (>= 20 caratteri) in codice tracciato
Kraken, con allowlist per marker dummy/test; stampa solo file:riga:regola.

## Finding aperto dipendenze

`pip_audit -r requirements.txt` (pip-audit 2.10.1, run 2026-12-25):

- pacchetto `pillow` 13.0.0 (dipendenza transitiva, non in
  `requirements.txt` diretto; non importato direttamente dal codice Kraken),
  `CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`, **nessuna versione fix
  disponibile** al momento della prova. Descrizione: overflow in
  `ImageMath` division/modulo su immagini mode `I` (TIFF craftato) può
  causare crash del processo che esegue `ImageMath`. Kraken non apre né
  decodifica immagini TIFF con PIL nei flussi applicativi esaminati
  (`grep` su `app/`, `honeypot/`, `broker/`, `activation/`: nessun import
  PIL); il rischio è quindi non raggiungibile tramite input Kraken noti, ma
  il pacchetto è installato nell'immagine.
- Disposizione: **rischio residuo aperto** (severità da confermare con
  upstream; impatto potenziale crash di processo se in futuro si usa PIL su
  input non fidato). Monitorare il rilascio di una versione fix e aggiornare
  requirements; non dichiarare verde l'audit.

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
  §10 con delta 2026-12-25 (K1–K8). È revisione interna sul tree di lavoro,
  non certificazione indipendente: la security review indipendente sul tree
  congelato resta da fare.
- Nessun push, merge, tag o deploy eseguito; branch locale `feat/kraken`.
- Gate GA non dimostrati: clean install/upgrade/uninstall su target puliti
  Windows/Linux; install suite e join Aegis-first→Kraken; E2E suite
  standalone+integrata con SSO reale e failure isolation; restore su host
  diverso; S3/MinIO reale; RDP live; K3b/K4b/VM; CAPE; K8s/HA; benchmark su
  host Compose definitivo; audit dipendenze pulito (pillow); security review
  indipendente sul tree congelato.
- Pacchetti (`packaging/server/...`) e file condivisi di suite/CI fuori dal
  perimetro modificato in questa sessione.
