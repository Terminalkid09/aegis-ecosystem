# Kraken 5.0 — CI, freeze e release gate (K8)

Data: 2026-12-26 (aggiornamento 2026-12-27, 2026-12-30 e 2026-12-31). Branch
`feat/kraken` / `5.0/par-kraken-analysis` / `5.0/par-kraken-deception`. Questo documento elenca i gate
eseguibili in locale e quelli ancora aperti. Kraken **non è dichiarato
GA-ready**: restano gate obbligatori non dimostrati (vedi §4).

## Aggiornamento 2026-12-30 — Deception VM, Lab ritirato, RDP/broker

Passaggio Deception/Pipeline sul branch `5.0/par-kraken-deception` (base
`ad423b2`), senza modificare `frontend/**`, `docs-private/**`, file CI
condivisi o stack live/condivisi.

- **Lab ritirato**: backend `/api/v1/lab/*` e UI native Lab rimossi (K4b fuori
  GA, non sviluppato). Restano solo record storici `/ops/lab-runs`
  (`data:read` in lettura, `lab:control` admin per scrittura legacy).
  Regressione: `test_rbac.py::test_retired_lab_routes_are_gone_and_lab_run_history_stays`,
  `test_ui_k5.py::test_retired_lab_ui_is_cleaned_up`.
- **Runtime Deception high-interaction VM implementato e provato**:
  `app/services/deception_vm.py` (QEMU/KVM disposable, overlay qcow2,
  `restrict=on`, hostfwd solo loopback, serial one-way + QMP, TTL/reset/stop/
  cleanup), API `/api/v1/ops/deception/vm*` (RBAC/audit), provisioning
  idempotente `scripts/provision_deception_vm.py`, preflight aggiornato.
  Prova live WSL Ubuntu/KVM (root, QEMU 8.2.2, Debian 12 genericcloud qcow2):
  **27/27 check PASS, exit 0** (SSH loopback reale, egress host/LAN/Internet/
  DNS bloccato, no share host, conflitto 409, reset pulito, stop/cleanup,
  TTL 10 s, base hash invariato). Dettagli e limiti in
  `docs/KRAKEN_VM_RUNTIME.md`.
- **Analysis `dynamic_analysis` e Deception `high_interaction` convivono nel preflight**: la corsia `5.0/par-kraken-analysis` ha implementato il runtime QEMU/KVM per `dynamic_analysis` (`qemu_vm_runtime.py`, gate WSL2/KVM PASS 2026-12-30, evidenza in `docs/benchmarks/5.0/raw/`). Il runtime Deception non abilita Analysis e non introduce fallback: con Deception attivo `profiles.high_interaction=available` e `profiles.dynamic_analysis` dipende dal proprio runtime/golden manifest; nessun profilo usa il native lab o un fallback in-process. `analysis.js` e `dashboard.js` mostrano entrambi gli stati senza dichiarare disponibilità non verificate.
- **RDP live container PASS**: rerun `python scripts/k3_rdp_live_probe.py` →
  **exit 0** con risorse disposable (`kraken-rdpit-951c85fc-*`), API reale,
  `xfreerdp3` in container, 5 righe evento API, login reale verificato,
  password assenti, stack condiviso invariato 20→20, cleanup pulito
  (`clean=true`, `images_removed=true`). Resta container xrdp, non VM.
- **Broker tmpfs chiuso**: `/home/sandbox` uid 1000 mode 0700, `/tmp` mode
  1777; prova `broker_disposable_proof.py` → **exit 0**, estrazione SHA-256
  di artefatti `/tmp` e `/home/sandbox`, symlink saltato, cleanup pulito.
- **Test mirati**: 196 passed (Deception VM, preflight K3b, Analysis engines,
  RBAC, UI K5, broker capture, socket proxy, docker manager), exit 0; suite
  mirata estesa il 2026-12-30 (aggiunti K3 residual/telemetry/pipeline/
  deception evidence/rdp log shipper, compose exposure, activation honesty,
  health broker, security) **294 passed, exit 0** in 41,27 s;
  `test_source_ip_linux.py` + `test_smb_engine.py` in WSL (**2 passed**,
  exit 0); ruff pulito sui file modificati. Evidenza 2026-12-30 completa in
  `docs/KRAKEN_CLAIM_MATRIX.md` e `docs/KRAKEN_SENSOR_TELEMETRY.md`.
- **Gate ancora aperti**: guest Windows/escape/stress del runtime QEMU, escape/stress
  hypervisor e benchmark overhead K3b, immagine RDP/Windows guest con
  licenza operatore, KVM accessibile in WSL solo via root, clean
  install/upgrade/uninstall (SK-14), join Aegis, E2E browser suite/SSO,
  screen reader, K8s/HA/K7, review sicurezza indipendente sul tree congelato,
  workflow CI condivisi, outbox Kraken→Aegis live. **Kraken non è GA-ready**
  e K3b non è dichiarato chiuso dalla sola prova Deception.

## Aggiornamento 2026-12-30 — chiusure backend e packaging SK-14 lato repo

- **SK-14 lato repository**: il compose confezionato include
  `aegis-kraken-backup` (cron 02:00, pass-through `OBJECT_STORE_*`),
  `kraken_backup_data` montato read-only in API a `/backups`, status `0640`
  con gruppo API (`AEGIS_KRAKEN_UID`), `BACKUP_RPO_SECONDS`,
  `AUDIT_RETENTION_DAYS` e `KRAKEN_INGEST_ANALYSIS_SUMMARY_ENABLED`;
  `postinst`/`configure-server.ps1` creano la passphrase; `Dockerfile.backup`
  compatibile classic builder. Test statici: `test_packaging_ci_contracts.py`
  (9) + `test_server_packaging.py` (17) = 26 passed. Prova container reale:
  status `640 0:1000` leggibile da UID `1000`
  (`docs/benchmarks/5.0/raw/kraken-backup-status-permissions-2026-12-30.txt`).
- **Runtime VM nativo**: gate reali WSL2/KVM 2026-12-30 PASS — runtime v2
  13/13 (5,63 s), boundary 35/35 (18,13 s), provider in container
  `aegis-kraken:local` con `/dev/kvm` 7,8 s; overlay Compose opt-in
  `docker-compose.native-vm.yml` (dev e packaging), base senza `/dev/kvm`.
- **Outbox**: `raw.analysis_summary` dietro flag opt-in default disattivo
  (`AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED=false`), test 25 passed.
- **Retention audit**: `AUDIT_RETENTION_DAYS=365` ed
  `enforce_audit_retention` con audit `retention.audit.delete`; tamper-proof
  resta esterno (WORM/SIEM).
- **Restano esterni/bloccati**: clean install/upgrade/uninstall da target
  pulito, round-trip S3 sul pacchetto, login Xorg/XFCE RDP, `docker compose
  run` del gate (plugin Compose assente in WSL), guest Windows,
  `high_interaction` (altra sessione), host fisico/soak, review indipendente,
  interop Brain live e workflow CI condivisi. Le righe storiche
  2026-12-26/27 che indicano SK-14 aperto o compose confezionato incompleto
  sono superate da questa sezione.

## Aggiornamento 2026-12-28 — risoluzione Pillow (ReportLab rimosso)

Commit `648a4dd` (`fix(kraken): generate PDF reports without ReportLab and Pillow`):
ReportLab era usato solo per generare PDF testuali/tabelle in
`app/services/report.py` e `app/services/report_pro.py`; richiedeva
`pillow>=9.0.0`, unica fonte del finding `pillow 13.0.0` (CVE-2026-137940 /
GHSA-rr9w-vmjp-9cg9) senza fix pubblicata. I due moduli usano ora
`app/services/pdf_writer.py`, writer PDF 1.4 puro standard library
(paragrafi, tabelle, paginazione, header/footer, escaping literal string,
colori con fallback); `reportlab==4.2.0` e `app/core/pil_guard.py` sono
rimossi, `requirements.txt` non richiede più Pillow e
`tests/unit/test_pil_guard.py` è sostituito da `tests/unit/test_report_pdf.py`
(5 test: validità xref, testo/eventi, paginazione/footer, valori lunghi e
colori invalidi, subprocess senza import `PIL`/`reportlab`).
`tests/unit/test_generate_sbom.py` verifica che la closure reale non contenga
`reportlab`/`pillow`.

Evidenza locale (Python 3.15.2, `.venv315`, worktree isolato `.tmp/pdf-wt`):
`pytest tests/unit/test_report_pdf.py tests/unit/test_report_pro_escaping.py
tests/unit/test_generate_sbom.py tests/integration/test_export.py -q --no-cov`
→ 18 passed; `ruff check app tests` → `All checks passed!`;
`pip-audit -r requirements.txt --progress-spinner off` → exit 0,
`No known vulnerabilities found`; `python scripts/generate_sbom.py` → 81
componenti / 82 dependency entries, `reportlab`/`pillow` assenti,
`missing_versions=[]`. PDF renderizzati e letti con `pypdf`/`pypdfium2`
(`export.pdf` 1 pagina; report_pro 2 pagine con footer `Page 1`/`Page 2` e
tabelle). CI PR #52 sul commit `648a4dd`: `Kraken Build & Test` PASS (4m24s
e 4m16s nelle due run, include lint, unit, integration, `pip-audit` e build
immagini). Nessuna soppressione, allowlist o accettazione del rischio.
Restano storici i testi datati 2026-12-26/27 che descrivevano il finding
aperto e la mitigazione `63fffec`.

## Aggiornamento 2026-12-27

Commit Kraken-owned di questo passaggio: `7733406` (Ruff e gate locale),
`89d213d` (test backup indipendenti dall'orologio), `fa68dad` (SBOM
transitivo), `bb93df2` (mount `design-tokens.json` nel compose dev),
`9e2107c` (smoke lifecycle Compose). Nessuna modifica a frontend, packaging o
file CI condivisi.

| Gate 2026-12-27 | Comando | Esito |
|---|---|---|
| Ruff | `ruff check app tests` (anche in `ci_check.sh`) | pass, 8 `F401` rimossi, `All checks passed!` |
| Unit | `pytest tests/unit -q --no-cov` | pass 386 passed, 2 skipped (429,50 s; +8 vs 378: `test_generate_sbom.py` 7, `test_compose_exposure.py` +1; due test backup resi deterministici) |
| Integration | `pytest tests/integration -q --no-cov` | pass 55 passed (15,40 s) |
| Compose config | `docker compose --env-file .env.example -f docker-compose.yml config -q` | pass |
| SBOM | `python scripts/generate_sbom.py build/kraken-sbom.json` | pass, CycloneDX 1.5 83 componenti / 84 dependency entries, edge `reportlab->pillow`, `pillow 13.0.0` visibile, `unresolved_metadata` 7 nel venv parziale, `missing_versions=[]` |
| Compose lifecycle dev | `python scripts/k2_compose_lifecycle.py` | pass: progetto `kraken-compose-19c1016d`; build 7,243 s, health 3,723 s, `alembic_version=0009`, setup admin monouso, upload C++ `complete`/`no_indicators_in_declared_checks`, audit row, storage 200, recreate API health 2,177 s con login/job/revision 0009, cleanup pulito; non è pacchetto/upgrade versionato/join |
| Dependency audit | `python -m pip_audit -r requirements.txt --progress-spinner off` | **fail** (1 finding `pillow 13.0.0` CVE-2026-137940, `Fix Versions` vuoto; PyPI 13.0.1/13.1.0 HTTP 404; nessuna soppressione) |
| Secret scan | `python scripts/secret_scan.py` | pass, 185 file, 0 finding |
| CI locale completa | `SKIP_PIP_AUDIT=1 ... bash scripts/ci_check.sh` | exit 0 (pip-audit saltato esplicitamente e verificato separatamente FAIL) |

La tabella seguente è lo storico del 2026-12-26; per il 2026-12-27 vale
la sezione precedente.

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
| Unit test | `pytest tests/unit -q --no-cov` | pass (363 passed, 2 skipped, 361,87 s; +29 vs `981f021`: backup status/RPO 15, backup script failure-mode/restore 12, object store `validate` 1, KVM-ready lockout 1; inclusi test shell lenti con fake gpg/docker/boto3) |
| Integration test | `pytest tests/integration -q --no-cov` | pass (55 passed, 16,56 s) |
| Migrazioni | test unit su SQLite (`test_migrations.py`, `test_sensor_telemetry_k3.py`) + prova reale Postgres 0001→0009→0008→0009 (`scripts/k2_real_integration.py`) | pass |
| Compose config | `docker compose --env-file .env.example -f docker-compose.yml config -q` con env dummy (POSTGRES/REDIS/GRAFANA password, SECRET_KEY, INTERNAL_API_KEY, SANDBOX_BROKER_TOKEN) | pass; render con env S3 fittizie verificato: `kraken_backup` riceve `OBJECT_STORE_BACKEND` e le 7 `OBJECT_STORE_S3_*` (`test_compose_exposure.py` 4 passed) |
| Dependency audit | `python -m pip_audit -r requirements.txt --progress-spinner off` | **fail: 1 finding aperto** (vedi §2; riverificato 2026-12-26: invariato) |
| SBOM | `python scripts/generate_sbom.py build/kraken-sbom.json` (CycloneDX 1.5) | pass, 33 componenti |
| Lab containment | `pytest tests/unit/test_lab_wave7.py -q --no-cov` | pass (24 test: schema/template, path traversal, cap connessioni/TTL, HTTP head timeout/trickle, XSS escape, stop/reset, isolamento completo dichiarato in `/lab/templates`, `/lab/start` e `/lab/status` running, outbox; dettagli `docs/KRAKEN_LAB.md`) |
| Triage statico / capability | `pytest tests/unit/test_static_cpp.py tests/unit/test_analysis_engines.py -q --no-cov` | pass (12 test C/C++ incluso `next_step` "do not treat as benign" per sorgenti e testo senza indicatori; 11 test analysis engines incluso `http`/`cape` esterni configurati con `managed_vm_profiles` ancora `not available` e KVM-ready simulato ancora `not available` con upload detonation 400, nessun fallback al native lab `f99df51`) |
| Backup/restore | `python scripts/k6_backup_restore_drill.py` (Postgres 16 reale + MinIO isolato, GPG, due stack isolati A→B) | pass (cross-host 2026-12-26 `kraken-k6drill-672ead88-*` → `kraken-k6drill-55468945-*`: backup 25,195 s, restore 13,756 s, 4 archivi DB 4.305/config 394/storage 271/S3 564 B, sidecar `.sha256` con solo basename portabile, stack A distrutto prima del restore, stack B con rete/volumi/porte/credenziali diverse e bucket vuoto, oggetto S3 27 B con SHA-256 e riga DB, `backup_status.check --verify-content` → `state=ok`/`alert=false`/checksum e copertura ok, failure-mode reali su B (checksum errato, DB non disponibile, SQL parziale con rollback single-transaction, S3 non disponibile→0 oggetti→retry ok), `secrets_in_logs=false`, cleanup pulito, stack 20→20, MinIO rimosso; RTO 13,756 s; RPO target 86400 s con età osservabile ma RPO produttivo non misurato; run precedente `79deccdf`→`1d942531` conservato in `docs/KRAKEN_BACKUP_RESTORE.md`) |
| Backup status/RPO | `pytest tests/unit/test_backup_status.py tests/unit/test_backup_scripts.py -q --no-cov` + endpoint API + K6 | pass (15 test stato/RPO/archivio mancante/parziale/tamper/exit code/API 401+stale+failed/redazione; 12 test backup script con fake gpg/docker/boto3: staging/status/copertura, fallimento DB/S3, storage mancante, retry e recovery, restore single-transaction, pre-stage fallito prima di DB/file, S3 failure+retry, nessun segreto; K6 verifica stato su host A e failure-mode su host B; `/ops/backup-status` richiede `ops:read` e segnala `never_run`/`failed`/`stale`/`invalid` con `alert=true`) |
| Backup S3 helper | `pytest tests/unit/test_object_store_backup.py -q --no-cov` + `docker build -f Dockerfile.backup` e `import boto3` | pass (11 unit test con fake S3: export paginato, manifest/checksum, round-trip, tamper, path/prefisso/bucket errati, head size, `validate` senza client S3, env/secret, errore client inatteso senza credenziali nei log; immagine backup Alpine ricostruita con `backup_status.py`, boto3 1.28.12 e helper eseguibile, immagine rimossa) |
| Browser smoke | `python scripts/k5_browser_smoke.py` (Edge headless + Playwright, Postgres/Redis reali) | pass, 10 check (rerun 2026-12-26: report C++ con verdict esplicito, 0 errori console/pagina, cleanup pulito, stack 22→22; vedi `docs/KRAKEN_REAL_INTEGRATION.md`) |
| S3/MinIO reale | `python scripts/k2_s3_real_integration.py` (MinIO isolato) | pass (rerun 2026-12-26 exit 0: upload 172 B, analisi `complete`/`no_indicators_in_declared_checks`, delete verificato, retention job+oggetto, MinIO fermo upload 503 in 6,183 s e health/ingest 200/201, `shared_stack` 22→22, cleanup pulito; immagine MinIO rimossa dopo le prove) |
| RDP live | `python scripts/k3_rdp_live_probe.py` (xrdp ricostruito + FreeRDP3 + API) | pass (rerun audit 2026-12-25: 5 eventi RDP in DB/API, `credential_success=true` persistito, password assenti, `images_removed=true`, cleanup pulito; non rieseguito il 2026-12-26, nessuna modifica RDP) |
| Benchmark | `python scripts/benchmark_kraken.py` | non rieseguito il 2026-12-26; run post-fix `f1da2eb`: idle p95 8,25 ms/RSS 139,30 MB; steady 39,90 rps 0 errori p95 148,11 ms; burst 120 richieste 0 errori; recovery 19,90 rps 0 errori p95 113,28 ms; 4/4 analisi sequenziali + 4/4 upload concorrenti (limit 2, wall 0,285 s, 0 errori); cleanup pulito, `shared_stack` 24→24 |
| Nginx sintassi | `docker run --rm nginx:1.27-alpine nginx -t` con cert dummy e `proxy_request_buffering off` | pass (container disposable rimosso) |
| Contratti packaging (read-only) | `sh -n` su 8 script Kraken + parse YAML compose packaging + `pytest scripts/tests/test_server_packaging.py` | pass (8 script ok, YAML 9 servizi valido, 17 test condivisi pass); diff integratore `feat/packaging-ci` (`0333aa0` S3 env e RDP `cap_drop: ALL`, `28a92a9` test) rivisto: mapping coincide con `config.py`, restano da verificare E2E pacchetto/S3 reale, login completo Xorg/XFCE e clean install/upgrade/uninstall; handoff in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, file condivisi non modificati da questa corsia; SK-14 aperto |

`SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` esegue tutto tranne l'audit
dipendenze; non maschera il finding: la CI di release deve fallire finché il
finding non è risolto o formalmente accettato con motivazione. Esecuzione
2026-12-26 sul codice `a2ab8a7` + `91feab6` + `f99df51`: exit 0, secret scan
184 file 0 finding, unit 363 passed/2 skipped (361,87 s), integration 55
passed (13,37 s), compose config, SBOM 33 componenti;
`bash scripts/ws_check.sh d` → docs-links ok; `git diff --check` exit 0.
`pip_audit -r requirements.txt` resta exit 1 solo Pillow 13.0.0;
`pip check` → `No broken requirements found`. Test mirati backup status/scripts/
object store/analysis: 49 passed (15+12+11+11; i due file shell includono
fake gpg/docker/boto3). K6 reale esteso exit 0: stato `ok`, failure-mode
fail-closed e cleanup pulito.

Compatibilità Python 3.11: l'immagine di produzione usa Python 3.11 e
valuta le annotazioni alla definizione; `app/core/metrics.py` usava
`Optional[float]` senza import (visibile solo su Python 3.11, mascherato da
Python 3.15). Corretto in `f5af8e6`; verificato con import di `app.main` in
container Python 3.11.18 e con il test unitario
`test_metrics_runtime_compat.py` (`get_type_hints`).

`scripts/secret_scan.py` cerca chiavi private PEM, token AWS/GitHub/Slack e
assegnazioni letterali di segreti (>= 20 caratteri) in codice tracciato
Kraken, con allowlist per marker dummy/test; stampa solo file:riga:regola.

## Finding dipendenze (storico — risolto 2026-12-28)

> Risolto in `648a4dd`: ReportLab e Pillow rimossi, `pip_audit -r
> requirements.txt` exit 0 e SBOM senza `pillow`. Il testo seguente resta
> come evidenza storica del finding aperto e della mitigazione `63fffec`.

`pip_audit -r requirements.txt --progress-spinner off` (pip-audit 2.10.1, run
2026-12-26, exit 1; stesso finding; riverifica finale 2026-12-26: invariato;
`pip index versions pillow` LATEST 13.0.0, JSON PyPI 13.1.0 HTTP 404; OSV/GitHub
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

Riverifica 2026-12-27: `pip_audit -r requirements.txt --progress-spinner off`
resta exit 1 con lo stesso finding `pillow 13.0.0`; `pip index versions
pillow` LATEST 13.0.0; JSON PyPI `13.0.1` e `13.1.0` HTTP 404; OSV
`last_affected 13.0.0`; GHSA `vulnerable_version_range <= 13.0.0`,
`first_patched_version None`; `pip check` → nessun requisito rotto. Il nuovo
SBOM (`fa68dad`) registra `pillow 13.0.0` nella closure transitiva
(`reportlab -> pillow`) con 83 componenti e 84 dependency entries; la lista
`unresolved_metadata` è valorizzata nel venv parziale locale e deve essere
vuota in un ambiente completo. Nessuna soppressione; gate FAIL/aperto.

Mitigazione tecnica 2026-12-28 (`63fffec`): `app/core/pil_guard.py`
disabilita `PIL.ImageMath` (sostituisce `unsafe_eval`/`lambda_eval`/`eval` e
`_Operand.apply`, e le entry `_imagingmath.binop`/`unop`, con funzioni che
sollevano `RuntimeError`) prima dell'import di reportlab, richiamato da
`app/main.py`, `app/services/report.py` e `report_pro.py`. Test
`tests/unit/test_pil_guard.py`: processo figlio con `INT32_MIN / -1` bloccato
da `RuntimeError` (nessun crash SIGFPE) e PDF ancora generato; passato nel
venv locale (Pillow 13.0.0, reportlab 5.1.0) e nel container
`aegis-kraken:local` (Pillow 13.0.0, reportlab 4.2.0) con
`DESIGN_TOKENS_PATH=/app/design-tokens.json` e mount design-tokens. Il guard
riduce l'esposizione effettiva ma non sostituisce la fix: `pillow 13.0.0`
resta installato e transitivamente importato, `pip_audit` resta exit 1,
nessuna soppressione e gate FAIL/aperto fino a `pillow>=13.1.0` o formale
accettazione del rischio firmata.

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

## Integrazione futura: configurazione e acceptance criteria (clean install, join, E2E suite)

Questa sezione prepara la fase d'integrazione successiva e separa i test
unitari/d'integrazione locali (già eseguiti) dalle prove di accettazione su
target puliti. **I test su pacchetti di questa sezione non sono stati
eseguiti**: richiede coordinamento con gli owner Packaging, CI e suite. Il
2026-12-27 è stato eseguito solo lo smoke lifecycle sul compose dev
standalone (`k2_compose_lifecycle.py`, §Aggiornamento 2026-12-27), che non
installa `.deb`/`.msi`, non prova un upgrade di versione né il join. Lo stack
live `127.0.0.1:13000` e `aegis-w3` non vanno usati. Riferimenti:
`packaging/server/{kraken,aegis-suite}/`, `scripts/tests/test_server_packaging.py`,
`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`.

| Livello | Cosa copre | Dove gira | Stato |
|---|---|---|---|
| Unit/integration locali | logica Kraken, API, migrazioni SQLite, fake S3/Redis, backup status/RPO, failure-mode restore | worktree `services/kraken`, SQLite temporaneo + Redis finto | PASS (386 passed/2 skipped, 55 integration al 2026-12-27; non sostituisce install/E2E) |
| Smoke lifecycle Compose dev standalone | build API/broker dal worktree, migrazioni 0009, setup admin, upload C++, audit/storage, recreate API, cleanup | Docker locale, progetto `kraken-*` disposable | PASS 2026-12-27 (`9e2107c`, `bb93df2`; non sostituisce pacchetto `.deb`/`.msi`, upgrade versionato o join) |
| Clean install/upgrade/uninstall Kraken | pacchetto `.deb`/`.msi`, primo avvio, S3, RDP, backup/restore, uninstall | host/VM disposable Linux/Windows con root/admin, systemd e Docker Engine | **BLOCKED** (target pulito assente; SK-14 aperto) |
| Clean install suite + join Aegis-first → Kraken | Aegis prima, join Kraken, segreti SSO/ingest, upgrade, uninstall ordinato | due host/VM disposable (o host pulito) con pacchetti stesso commit | **BLOCKED** (stack suite pulito assente) |
| E2E browser suite | SSO browser, navigazione, cockpit Aegis, failure isolation, cleanup | stack suite isolato approvato + Playwright/Edge headless | **BLOCKED** (target/owner assenti; smoke standalone Kraken non basta) |

### Checklist ripetibile (eseguire in ordine, registrare exit code e log)

- [ ] P0: verificare branch/commit, working tree pulito, stesso commit per pacchetti/immagini, target disposable pulito e stack live `127.0.0.1:13000` non in uso; `git diff --check`, `ws_check.sh d`.
- [ ] P1: eseguire `SKIP_PIP_AUDIT=1 ci_check.sh` (e `pip_audit` separato per registrare il finding Pillow); salvare log e SBOM.
- [ ] P2: build pacchetto/immagini dallo stesso commit; verificare manifest/checksum/SBOM e `docker compose config` con env fittizie (incluso pass-through S3 e mount status backup).
- [ ] P3: clean install Kraken standalone su Linux poi Windows (o VM pulita); verificare servizi, health, setup token, cambio password, permessi file/env e assenza segreti in log.
- [ ] P4: upload/analisi C++ con verdetto esplicito; S3 reale con MinIO isolato (upload/delete/retention/failure); RDP live fino a Xorg/XFCE; failure isolation DB/Redis/S3.
- [ ] P5: backup del servizio con DB/VM/S3 reali; verificare 4 archivi+sidecar, cron 02:00, `backup_status.py check --verify-content` `state=ok`/`alert=false`, endpoint `GET /ops/backup-status` `ok`; simulare stato mancante/scaduto/fallito e verificare `alert=true`; nessun segreto in stato/log.
- [ ] P6: restore cross-host su stack/host fresco dopo distruzione del primo; verificare conteggi, schema, file, config, oggetto S3 e failure-mode (checksum errato, DB giù, SQL parziale, S3 giù+retry); misurare RTO e documentare RPO target e limite non misurato.
- [ ] P7: clean install Aegis, poi `aegisctl join`/`kraken-join.sh`; verificare `aegis_shared`, segreti SSO/ingest distinti, audit join, retry idempotente, login SSO viewer/analyst/admin, eventi visibili in Aegis, 403 viewer, failure isolation e upgrade/uninstall ordinato.
- [ ] P8: E2E Playwright suite da cold start (SSO, cockpit, C++ verdict, timeline, failure isolation, cleanup) con trace/screenshot/log; screen reader e security review indipendente in sessione separata.
- [ ] P9: cleanup e artefatti: VM/host distrutto o ripristinato, nessun container/rete/volume/temp residuo delle prove, stack condiviso invariato; allegare commit, comandi, exit code, log, checksum e esito cleanup; aggiornare claim matrix/security review solo con esiti verdi.

### A. Clean install / upgrade / uninstall Kraken standalone (Linux `.deb`, Windows `.msi`)

Configurazione richiesta:

- host/VM disposable senza dati o servizi condivisi, snapshot/pulizia dopo
  ogni prova, root/`sudo -n` su Linux o admin su Windows, systemd, Docker
  Engine; Linux e Windows provati separatamente;
- pacchetti Kraken e immagini costruiti dallo **stesso commit** candidato e
  relativi manifest/checksum/SBOM, con l'eventuale diff Packaging/CI già
  integrato; nessun riuso di immagini/stack live;
- configurazione da `.env`/`kraken-env.sh`: `SECRET_KEY`,
  `INTERNAL_API_KEY`, password Postgres/Redis e account di prova fittizi,
  `KRAKEN_OBJECT_STORE_BACKEND` (`local` e poi `s3`), sette variabili
  `KRAKEN_OBJECT_STORE_S3_*` verso un MinIO isolato (bucket/prefix dedicati),
  passphrase backup in file `0400` fuori da `BACKUP_DIR`;
- stato backup/RPO: mount read-only del volume/status file verso API e backup
  con UID/GID coerenti o permessi di gruppo `0640` (mai world-readable),
  `BACKUP_STATUS_FILE` uguale nei due servizi e `BACKUP_RPO_SECONDS=86400`;
  verificare `GET /ops/backup-status` `ok` dopo un backup e `alert=true` con
  stato mancante/scaduto/fallito (richiesta 4 in
  `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`);
- per la prova S3: MinIO disposable con endpoint loopback interno, oggetto
  campione e log senza segreti; per RDP: client FreeRDP3 reale e rete di test
  isolata, non esposta fuori dal lab.

Acceptance criteria (tutti obbligatori per il pacchetto):

1. install pulito exit 0; servizio/container attivi, `/api/v1/health` 200,
   UI raggiungibile; setup token monouso funzionante e password admin
   iniziale cambiata; nessun segreto in log o file world-readable.
2. upload/analisi di un sorgente C++ via UI/API: report
   `complete`/`no_indicators_in_declared_checks` con verdetto esplicito e mai
   `clean`; con backend `s3` upload, analisi, delete verificato, retention e
   `GET /ops/storage` coerenti; RDP live completo fino a sessione Xorg/XFCE
   con FreeRDP3, eventi in API/DB, password assenti e `cap_drop: ALL` con
   allowlist funzionante.
3. backup cifrato eseguito dal servizio backup del pacchetto: il compose
   confezionato deve passare `OBJECT_STORE_BACKEND` + sette
   `OBJECT_STORE_S3_*` anche a `kraken_backup` (richiesta 2/SK-14); quattro
   archivi (DB, config, storage, S3 se configurato) con sidecar `.sha256`
   portabili; cron giornaliero 02:00 presente nel container backup e riga di
   log generata; `backup_status.json` leggibile dall'API, `GET
   /ops/backup-status` `state=ok`/`alert=false` con copertura completa e
   `alert=true` su stato mancante/scaduto/fallito; restore su un secondo
   stack/host fresco (prima distruzione del primo, credenziali diverse,
   bucket vuoto) con verifica conteggi, file, config, schema e oggetto S3;
   RTO misurato e RPO target ≤24 h documentati, con evidenza che l'età
   dell'ultimo backup valido è osservabile e che l'RPO produttivo nel tempo
   non è misurato dal drill.
4. upgrade dal pacchetto precedente conserva DB, config e backup; migrazioni
   applicate e verificate; rollback immagine con downgrade/restore provato;
   uninstall rimuove servizi, file, container, reti e volumi creati (senza
   cancellare backup dichiarati dall'operatore) e non lascia residui Docker.
5. pulizia e artefatti: host/VM distrutto o riportato allo stato pulito;
   allegare commit pacchetto, comandi, exit code, log/trace, checksum, esito
   cleanup. SK-14 può chiudersi solo con questi esiti verdi.

### B. Clean install suite e join Aegis-first → Kraken

Configurazione richiesta:

- due host/VM disposable (o un host pulito con Aegis installato per primo) con
  Docker/systemd, rete isolata e nomi/porte dedicati; oppure lo stesso host
  solo se il packaging lo supporta e i test di isolamento lo consentono;
- pacchetti Aegis, Kraken e suite dello stesso commit, con `aegisctl` e wiring
  `packaging/server/aegis-suite/wire.sh`; `KRAKEN_SSO_SECRET`,
  `INTERNAL_API_KEY` e segreti ingest temporanei allineati tra i servizi;
- account di prova admin/analyst/viewer, backup pre-join e snapshot del
  target; nessun accesso a Internet richiesto salvo dipendenze già nel
  pacchetto; MinIO locale solo se si prova S3.

Acceptance criteria:

1. install pulita di Aegis verificata (health, login, DB) **prima** di
   installare Kraken; poi join con il comando supportato (`aegisctl join` /
   `kraken-join.sh`), exit 0, configurazione `aegis_shared`/rete coerente e
   retry idempotente o errore esplicito senza duplicati.
2. segreti SSO/ingest corrispondenti tra Aegis, Kraken e frontend ma distinti
   dagli altri segreti; nessun segreto stampato in stdout/log; audit del join
   presente.
3. login browser attraverso la suite (SSO) con i tre ruoli; upload analisi
   C++ ed eventi da Kraken visibili in Aegis secondo il contratto; 403 per
   viewer; nessun fallback a `clean`/lab VM su errore.
4. failure isolation: con Kraken fermo health/login Aegis restano disponibili;
   con Aegis/Brain fermo Kraken mostra errore esplicito e non perde dati;
   riavvio/riconnessione documentati; backup/restore Kraken funzionante anche
   dopo il join.
5. upgrade suite e uninstall ordinato (Kraken prima di Aegis) senza residui;
   evidenza completa allegata. File condivisi modificati solo dall'owner
   Packaging/suite, non da questa corsia.

### C. E2E suite browser (SSO, cockpit Aegis, failure isolation)

Configurazione richiesta:

- stack suite isolato approvato (Postgres/Redis, Brain, Kraken, frontend,
  reverse proxy/TLS di test) con account e dati seed E2E del packaging, mai
  dati/stack di produzione o `127.0.0.1:13000`;
- browser Playwright con versione pinnata (Edge headless è disponibile in
  questo ambiente; Chrome non è presente; usare il browser installato dal
  runner) e skill `e2e-playwright` per la futura esecuzione;
- trace/screenshot/log conservati come artefatti; stack avviato da zero
  (cold start) per ogni run e distrutto a fine prova, solo risorse della
  corsia.

Acceptance criteria:

1. suite Playwright eseguita da zero su stack pulito, exit 0, 0 errori
   console/pagina, versione/build verificati nel processo in esecuzione; i
   test unit/integration non contano come E2E.
2. percorsi coperti: login SSO suite con viewer/analyst/admin; navigazione
   dashboard/events/analysis/operations; upload C++ con verdetto esplicito
   (`no_indicators_in_declared_checks`, mai `clean`); timeline con redazione
   segreti; cockpit Aegis che mostra eventi Kraken; 403 viewer; tastiera,
   skip link ed Escape; failure isolation (Kraken giù / Aegis giù) con
   messaggi espliciti; nessun dato residuo dopo cleanup.
3. artefatti: report Playwright, screenshot/trace, log, esito cleanup e
   riferimenti ai commit/pacchetti; la prova con screen reader reale resta
   una sessione manuale separata, non simulata dall'E2E.
4. aggiornare solo con esiti verdi `docs/KRAKEN_CLAIM_MATRIX.md` §6/§7,
   `docs/SECURITY_REVIEW_KRAKEN_5.0.md` (SK-14) e
   `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; fino ad allora questi gate
   restano **BLOCKED/SKIP** e Kraken non è GA-ready.

## Freeze, security review e gate GA

- Fix Kraken-owned 2026-12-27 (`7733406`, `89d213d`, `fa68dad`, `bb93df2`,
  `9e2107c`): Ruff e gate locale, test backup deterministici, SBOM transitivo
  con Pillow visibile e `unresolved_metadata`, mount `design-tokens.json` nel
  compose dev, smoke lifecycle Compose disposable (evidenza §Aggiornamento
  2026-12-27). Pillow resta FAIL/aperto; clean install/join/E2E/VM restano
  aperti o bloccati; Kraken non è GA-ready.
- Revisione di sicurezza: aggiornata in `docs/SECURITY_REVIEW_KRAKEN_5.0.md`
  §10 con delta 2026-12-25 (K1–K8) e aggiornamenti 2026-12-26 (SK-23
  plugin, SK-24 native lab, SK-25 preflight VM, backup S3) e 2026-12-27
  (Ruff, SBOM transitivo, Compose standalone, Pillow). È revisione
  interna sul tree di lavoro, non certificazione indipendente: la security
  review indipendente sul tree congelato resta da fare.
- Nessun merge, tag o deploy eseguito; il push è consentito solo per il branch `feat/kraken` dopo i controlli finali (esito nel report di consegna).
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
  screen reader reale; restore su host fisico separato/Windows pulito (il
  cross-host su secondo stack Docker isolato è ora coperto dal drill 2026-12-26);
  K3b/K4b/VM; CAPE; K8s/HA e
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
- Fix Kraken-owned 2026-12-26 (`c44e0d7`, `2bb999e`, `24bddf4`, `981f021`):
  sidecar checksum portabili con solo basename e verifica da directory
  archivio (fallback legacy limitato ai sidecar legacy; un sidecar basename con
  hash errato fallisce chiuso, test negativo/positivo); K6 cross-host con due
  stack isolati, distruzione A,
  credenziali/porte/rete/volumi distinti su B, RPO target ≤24 h; test lab
  completo su `/lab/start` e `/lab/status` running, lockout
  `managed_vm_profiles` con detonation `http`/`cape`, wording triage
  "do not treat as benign". Gate: ci_check 334 passed/2 skipped + 55
  integration, `pip_audit` exit 1 solo Pillow, K6 cross-host exit 0, cleanup
  pulito; restano aperti tutti i gate esterni e la sezione Integrazione
  futura sopra.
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
- Fix Kraken-owned 2026-12-26 (`a2ab8a7`, `91feab6`, `f99df51`): stato
  backup/RPO osservabile (`backup_status.py`, status JSON `0600`/rename
  atomico, CLI exit code, `GET /api/v1/ops/backup-status`, retry e staging),
  restore fail-closed (pre-stage/decrittografia/validate S3 prima di DB/file,
  DB `--single-transaction`, import S3 dopo validazione), drill K6 esteso con
  status/failure-mode su host B, regressione KVM-ready con lockout managed VM
  e nessun fallback al native lab. Evidenza 2026-12-26: unit 363 passed/2
  skipped, integration 55 passed, secret scan 184 file 0 finding, K6 exit 0
  con cleanup pulito e stack 20→20, `pip_audit` exit 1 solo Pillow 13.0.0
  (13.1.0 PyPI HTTP 404, nessuna soppressione). Restano aperti: RPO
  produttivo nel tempo, trasporto notifiche alert, mount status nel compose
  confezionato (SK-14), restore su host fisico/volumi grandi, versioning/
  object lock, guest isolation/VM (BLOCKED), clean install/join/E2E suite,
  screen reader, K8s/HA, review indipendente e workflow CI condiviso.

## Verifica 2026-12-29 — corsia `5.0/par-kraken-analysis` (base `7383012`)

- **Isolamento suite (AUD-29-08)**: `tests/conftest.py` aggiunge la fixture
  autouse function-scope `clean_database(setup_database)` che cancella le
  tabelle `Base.metadata.sorted_tables` in ordine inverso prima di ogni test
  (stessa SQLite condivisa, nessun assert indebolito, nessun test saltato).
  Regressione mirata
  `pytest tests/unit/test_lab_wave7.py tests/integration/test_events.py tests/integration/test_export.py -q --no-cov`
  -> **35 passed**, exit 0.
- **Suite completa in una sola invocazione**:
  `pytest tests -q --no-cov` -> **548 passed, 2 skipped, 29 warnings in 844,72s**,
  exit 0. Il comando resta lo stesso; la CI può continuare a separare
  unit/integration.
- **Gate locale K8**:
  `PYTHON_BIN=../../../aegis-ecosystem/.venv315/Scripts/python.exe SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh`
  -> exit 0: `python-compileall`, `js-syntax` (`node --check`), `secret-scan`
  (`scanned 188 files, findings 0`), `ruff-lint`, `unit-tests`
  (**493 passed, 2 skipped in 670,16s**), `integration-tests` (**55 passed in
  17,71s**), `compose-config`, `sbom` (81 componenti / 82 dependency entries,
  `build/kraken-sbom.json` ignorato da git); `pip-audit` saltato in questo
  comando con `SKIP_PIP_AUDIT=1`.
- **Dipendenze**: `pip_audit -r requirements.txt --progress-spinner off`
  eseguito a parte -> exit 0, `No known vulnerabilities found`.
- **Lint/sintassi/diff**: `ruff check app tests` exit 0,
  `node --check app/static/js/*.js` exit 0, `git diff --check` exit 0.
- **Test mirati**: `test_ui_k5.py` (13) + `test_k3_residuals.py` (10) +
  `test_sensor_telemetry_k3.py` (12) -> **35 passed**; lista mirata di 16
  file (`test_static_cpp`, `test_static_formats`, `test_analysis_engines`,
  `test_file_analysis`, `test_cape_adapter`, `test_detonation_cape`,
  `test_report_pdf`, `test_report_pro_escaping`, `test_retention_k2`,
  `test_retention_job`, `test_retention`, `test_upload_limits`,
  `test_upload_cleanup`, `test_ui_k5`, `test_k3_residuals`,
  `test_sensor_telemetry_k3`) -> **197 passed**.
- **Non verificato**: browser/E2E Playwright (`k5_browser_smoke.cjs`),
  screen reader, clean install/join, K8s/HA e review indipendente. La suite
  resta locale: nessuna modifica a workflow CI condivisi né a `packaging/**`.
