# Security review 5.0 — Kraken

Status: **complete for the 5.0.0 Wave 3 gate (2026-12-18, branch
`5.0/w3-closure`), delta-reviewed for Wave 4 (branch `5.0/w4-efficiency`),
and delta-reviewed for the security/realism pass (2026-12-23, branch
`5.0/integration-w3-w4`)**.
Reviewed against `dev` at `b04d798` plus the Wave 3/4 changes in PR #50. No
frozen contract was changed.

## 1. Scope

In scope: `services/kraken/app/`, `honeypot/`, `broker/` Python source,
templates (11 files), non-vendor JS (8 files), Dockerfiles (5 files, including
`Dockerfile.sandbox` and `rdp/Dockerfile`), and Kraken compose/profile
configuration. The adversary is assumed to already talk to the decoy: every
protocol engine (`asyncssh`, `pyftpdlib`, `impacket`, `xrdp`, sandbox-backed
shells) is an attack surface, and a compromised decoy is a foothold on the
same host as the SOC.

Out of scope: attacking systems not owned by the operator; real malware
handling; redesigning the honeypot architecture; Aegis Brain surface
(`docs/SECURITY_REVIEW_5.0.md`).

## 2. Method and rubric

Same severity rubric as the Aegis review. Targeted reads of every checklist
area, searches for HTML sinks (`innerHTML`, `|safe`), command execution,
upload paths and compose exposure, plus the Kraken unit/integration suites.

## 3. Checklist and dispositions

| Area | Disposition |
|---|---|
| Escape from decoy to host: path traversal in decoy filesystem, command injection in fallback shell, deserialisation, shell reaching mounted volumes or Docker socket (`asyncssh`, `pyftpdlib`, `impacket`, `xrdp`, sandbox shells) | **No new Critical/High finding in the reviewed surface.** Fallback shell commands are fixed literals; sandbox shell work runs through the broker with an allowed-prefix check; no `pickle.loads`/`yaml.load`/shell command construction from request input was found. Residual risk: protocol CVE response is dependency-driven (`pip-audit` runs in CI). |
| Sandbox boundary: broker reachability from decoy, what a decoy process can do to it, decoy reachability to internal network or Brain | **No new finding.** Broker and decoy share only the internal network; the broker's Docker socket is isolated from Brain; the sandbox container is `network_mode: none` in compose. |
| Default exposure: base compose keeps listeners internal, overlay publishes explicitly; no default publicly reachable decoy; no profile accidentally publishes a management port | **SK-01 fixed.** The standalone dev compose published all six decoy ports on `0.0.0.0`. They now bind loopback by default through `KRAKEN_SENSOR_PUBLISH_IP=127.0.0.1`; public lab exposure is explicit. The packaged compose already kept sensors internal. |
| Captured credentials: NetNTLMv2 hashes, SSH passwords, FTP uploads — storage, location, retention, read access, unauthenticated export | **No finding.** Captured credentials are pseudonymised with keyed HMAC; event export requires an authenticated user (admin/analyst as designed) and is rate-limited; no unauthenticated export route was found. |
| Uploads: file drops/uploads size limits, storage location, content-type trust, never executed/rendered | **No finding.** Uploads are bounded by `FILE_ANALYSIS_MAX_BYTES`, stored under generated job ids through the object-store abstraction, and static analysis never executes or renders the sample. ZIP entries are path-normalised and bounded. |
| Kraken auth/API: token handling, object-level authorization, stored XSS through captured user-agent/path in UI | **SK-02 fixed; SK-03 fixed.** Report HTML rendered attacker-influenced fields without escaping. All dynamic fields are now HTML-escaped and branding colours are restricted to hex; report HTML now loads only same-origin `report.css`/`js/report.js` (no external CDN, no inline scripts or event handlers), compatible with Caddy CSP and offline use; events/operations JS already escaped display fields. Auth uses HttpOnly/SameSite cookies, allowlisted JWT algorithms, single-use refresh/SSO JTIs and Redis fail-closed checks. |
| Retention versus evidence: deletion not triggerable by unauthenticated caller; assertions do not depend on deleted data | **No finding.** Delete/retention routes require admin or an authenticated internal caller; deletion verifies object removal. |
| Supply chain: pinned protocol libraries and documented CVE response for `impacket`/`asyncssh` | **No finding.** Dependencies are pinned in requirements; CI runs `pip-audit`; base images are digest-pinned in the packaged compose. |

## 4. Findings

| ID | Severity | Location | Exploitation path / preconditions | Fix | Verification |
|---|---|---|---|---|---|
| **SK-02** | High | `services/kraken/app/services/report_pro.py:254-468` | Stored XSS: a report title, branding fields, findings and captured event fields were concatenated into report HTML without escaping. An admin-created report with an attacker-influenced event/city or title could execute script in a viewer's browser; standalone nginx had no CSP. Precondition: authenticated admin generates a report, another authenticated user opens it. | All dynamic values now go through `html.escape`; branding colours are validated against `^#[0-9A-Fa-f]{3,8}$`; safe defaults apply. Regression test covers script/img/svg/iframe payloads. | `test_report_pro_escaping.py` passes in the Kraken test container (2 passed). Live stack report with `<script>`/`<img onerror>` in title, country and city: raw payloads absent, escaped markers present, Chromium `dialogs=0 inlineHandlers=0`, unauthenticated report GET 401 (`raw/w3-live-redteam-2026-12-18.txt`). |
| **SK-01** | Medium | `services/kraken/docker-compose.yml:158-164` | Default dev compose published SSH/HTTP/FTP/Telnet/SMB/RDP decoys on every host interface. Precondition: operator runs standalone compose on an untrusted network. | Decoy ports now bind `${KRAKEN_SENSOR_PUBLISH_IP:-127.0.0.1}` loopback by default; `.env.example` documents explicit lab opt-in. Regression test checks all six mappings. | `test_compose_exposure.py` passes (1 passed). Live stack ports bind `127.0.0.1` only. |
| **SK-03** | Low | `services/kraken/app/services/report_pro.py:426-438` | Report HTML loaded Tailwind from `cdn.tailwindcss.com` and relied on inline `<script>`/`onclick`, so viewers contacted a third-party CDN and Caddy CSP blocked the script/handler (broken styling/print and supply-chain exposure). Precondition: authenticated user opens a generated report. | Replaced the external CDN and inline JS with vendored same-origin `app/static/report.css` and `app/static/js/report.js`; print button uses an added event listener, no inline handlers. Regression test forbids external URLs and inline scripts/handlers. | `test_report_pro_escaping.py` 2 passed; live static assets HTTP 200 via Caddy and direct; Chromium `bodyBg=rgb(249,250,251) cardRadius=12px grid=grid printButton=true external=0 failed=0 pageErrors=0` (`raw/w3-live-report-browser-2026-12-18.txt`). |

No Critical finding remains open. SK-02 is High and fixed with a regression
test; SK-03 is Low and fixed with a live Chromium check.

## 5. Safe to expose publicly: **no by default; explicit lab profile only**

Do not expose the standalone Kraken stack or its decoy ports to the public
internet without an explicit, isolated lab network and operator review. The
default dev compose now binds both the decoy ports and the UI/TLS reverse proxy
to loopback (`KRAKEN_SENSOR_PUBLISH_IP`, `KRAKEN_UI_PUBLISH_IP`); remote access
still needs real certificates and network ACLs in front. Public exposure is an
explicit lab decision (`KRAKEN_SENSOR_PUBLISH_IP=0.0.0.0` in an isolated
network), never a silent default.

## 6. Executive summary

The review found and fixed a High stored-XSS flaw in Kraken report HTML, a
Medium default-exposure flaw in the standalone dev compose, and a Low
self-contained-report/CSP flaw (external CDN and inline scripts removed). With
those fixes, the reviewed Kraken surface has no open Critical or High finding.
Remaining risk is the inherent risk of running a decoy: keep decoys on an
isolated network, never publish them by default, and keep protocol libraries
patched.

## 7. Wave 4 delta — activation controller (2026-12-18)

Wave 4 adds `services/kraken/activation/main.py` (`aegis-kraken-control`), a
sixth Kraken Dockerfile (`Dockerfile.control`), the Kraken API endpoints
`GET/POST /api/v1/activation`, the `activation.js` dashboard panel, and
Compose/packaging wiring that starts Kraken core + controller while optional
sensors/RDP/broker containers stay stopped until activated.

| ID | Severity | Surface | Risk and precondition | Fix / controls | Verification |
|---|---|---|---|---|---|
| **SK-04** | Info (accepted residual) | `services/kraken/activation/main.py`, `docker-compose.yml`, `packaging/server/kraken/docker-compose.yml` | The controller mounts `/var/run/docker.sock` as a second socket holder (the broker already has it) and is reachable by other containers on `kraken_internal`; compromise of the controller or shared `KRAKEN_INTERNAL_API_KEY` is Docker-socket-equivalent on the host. Precondition: attacker already has code execution in a Kraken/controller container or the internal key. | Internal network only (`kraken_internal`, no `default`), non-root, `cap_drop: ALL`, `no-new-privileges`, caps 128m/0.15 CPU/64 PIDs; `X-Internal-API-Key` HMAC compare on `/status` and `/activate`; fixed allowlist of the three container names (no arbitrary image/container API); activation lock prevents overlapping transitions; Kraken API requires an authenticated user for GET and admin for POST; missing containers return 409. Residual socket risk is documented in `docs/THREAT_MODEL.md`. | Unit tests: 8 activation tests (401 wrong/missing key, RBAC through live API, modes, missing container 409, invalid mode 422). Live: direct controller no/wrong key → 401/401; Kraken unauth GET/POST → 401/401; viewer GET 200/POST 403; admin off/sensors/lab transitions verified with real containers; `raw/w4-consumption-live.txt` and `raw/w4-ui-live.txt`. |

No new Critical or High finding was introduced in Wave 4. The controller does
not widen the public network surface: it is not published on any host port,
and optional decoy/worker containers remain off by default.

## 8. Executive summary after Wave 4

The Wave 3 findings remain fixed (SK-01, SK-02, SK-03). The Wave 4 controller
adds one accepted Info residual (SK-04: Docker socket inside the private
Kraken network) with a fixed allowlist and internal-only exposure. No open
Critical or High finding remains in the reviewed scope.

## 9. Delta review — security and realism pass (2026-12-23)

Scope: standalone dev compose exposure, broker Compose hardening, SMB sensor
fingerprint/challenge handling, native lab runtime default banners and the
CAPEv2 host-isolation guidance. No frozen contract was changed and no
service was added.

| ID | Severity | Location | Exploitation path / preconditions | Fix | Verification |
|---|---|---|---|---|---|
| **SK-05** | Medium | `services/kraken/docker-compose.yml` (`kraken_nginx.ports`) | The standalone dev compose published nginx on `80:80` and `443:443` for all host interfaces, contrary to the internal/default-loopback exposure model. Precondition: operator runs the dev compose on an untrusted network. | Ports now bind `${KRAKEN_UI_PUBLISH_IP:-127.0.0.1}` with optional `KRAKEN_UI_HTTP_PORT`/`KRAKEN_UI_HTTPS_PORT`; `.env.example` and README document explicit opt-in. | `test_compose_exposure.py` 3 passed; `docker compose config` with required env rendered `host_ip: 127.0.0.1` for published 80 and 443 (and all six sensor ports). |
| **SK-06** | Low | `services/kraken/honeypot/sensors/smb_sensor.py` | SMB used the static challenge `KRAKEN!!` and NTLM target `KRAKEN`, a product fingerprint and a cross-session static challenge. Precondition: attacker probes the SMB decoy. | Challenge is 8 random bytes per sensor instance (Impacket) and per raw connection (raw engine); NTLM target uses `SMB_SERVER_NAME` (default `FILESERVER01`) encoded correctly as UTF-16LE. | `test_smb_rdp_sensors.py` 5 passed (signature/challenge, no `KRAKEN` target, random per-instance challenge); real Impacket engine test passed; full Kraken unit 183 passed. |
| **SK-07** | Low | `services/kraken/app/services/lab_runtime.py` | Native lab defaults leaked product/lab identity: HTTP `X-Lab-Host` header and default FTP banner `Kraken FTP ready`; easy fingerprint for a lab target. Precondition: attacker connects to a native lab listener without a custom banner. | Removed `X-Lab-Host`; default FTP banner is `vsFTPd 3.0.5`. | `test_runtime_default_banners_do_not_leak_lab_identity` (unit) verifies HTTP response and FTP banner contain no `Kraken`/`X-Lab-Host`; full Kraken unit 183 passed. |
| **SK-08** | Low | `services/kraken/docker-compose.yml` (`kraken_sandbox_broker`) | The standalone dev broker lacked the documented hardening (no `group_add` for the Docker socket GID, no resource limits/`cap_drop`/`no-new-privileges`), unlike the packaged compose; permissions could fail or push an operator to run it as root. Precondition: operator runs the dev broker on Linux. | Added `group_add: ${DOCKER_GID:-0}`, `cap_drop: ALL`, `no-new-privileges:true`, 512m RAM, 0.50 CPU, 200 PIDs limits; `.env.example` documents `DOCKER_GID`. | `test_compose_exposure.py` verifies group_add, security_opt, cap_drop and limits; YAML and `docker compose config` parsed cleanly. |
| **SK-09** | Low (docs) | `docs/KRAKEN_DETONATION.md` | The CAPEv2 integration guide did not give an explicit separate-KVM-host isolation checklist (API firewall allowlist, guest network without NAT/Internet, no shared folders/clipboard/USB, clean snapshot, token handling). Precondition: operator attaches CAPEv2 with an overly connected VM/host. | Added `Host KVM separato e isolamento` section with API source allowlist, isolated analysis guest network, clean snapshot, no shared folders/clipboard/USB, root-only token and no shared Docker volumes/socket. | Documented; `bash scripts/ws_check.sh d` docs-links ok. |

All findings in this delta are fixed. No open Critical, High or Medium finding
remains in the reviewed scope. Residual risk stays the inherent risk of running
decoys and of the Docker-socket broker/controller (SK-04); the standalone dev
compose defaults to loopback for UI, sensors and internal broker networking.

## 10. Delta review — pass Kraken 5.0 K1–K8 (2026-12-25)

Scope: modifiche Kraken K1–K8 sul branch `feat/kraken` (RBAC/SSO e audit,
retention/object storage, telemetria/enrollment/timeline/redazione comandi,
triage statico C/C++, preflight VM read-only, strumenti backup/restore/CI,
UI dashboard/events/analysis/operations). Revisione interna sul tree di
lavoro, non certificazione indipendente: la review indipendente sul tree
congelato resta gate GA.

### Modifiche con impatto security verificato

- **RBAC/SSO/Audit (K1)**: permission matrix chiusa, 403 senza metadati,
  assertion SSO monouso/iss/aud con Redis reale (prova K2/K3), promozione
  admin esplicita e auditata, revoca/`token_version`. Browser: viewer riceve
  403 su upload analysis e timeline; la pagina mostra errore permesso.
- **Retention (K2)**: cancellazione solo autenticata/admin o job interno;
  delete oggetto verificato prima di rimuovere il job; errori storage
  lasciano il job e producono audit/metriche. Prova su Postgres reale.
  MinIO reale: upload, `HeadObject` 404 dopo delete, retention rimuove job e
  oggetto con audit; con MinIO fermo upload 503 e `/ops/storage` 200 con
  errore senza fermare health/events/ingest.
- **Comandi catturati (K3)**: `app/core/redaction.py` maschera i valori
  segreti letterali (`Authorization`, `password/token/...=`, `curl -u`,
  `sshpass -p`, `--password`, `export *TOKEN/...`) prima di DB, outbox,
  event bus, Telegram e SIEM. Timeline: credenziali solo come presenza,
  nessun hash/plaintext, nessun path artefatti. Redazione lessicale
  best-effort: encoding/opzioni non riconosciute possono sfuggire; limite
  dichiarato e testato.
- **Enrollment sensori (K3)**: header `X-Sensor-Key` mai loggato; mismatch
  profilo riportato come `applied_version=0` (degraded), nessuna
  applicazione silenziosa.
- **RDP live (K3)**: `rdp/log_shipper.py` riconosce i formati reali di
  `xrdp-sesman` (`AUTHFAIL: user=... ip=...` e `created session (access
  granted)` con IP/porta), invia solo metadati limitati (IP, porta, username,
  esito, `session_id`) e non password o contenuto sessione; `rdp/Dockerfile`
  include `xorgxrdp` e `dbus` per avviare Xorg. Prova isolata con FreeRDP3
  reale: 5 eventi RDP in DB/API (auth failed + session success), sessione
  avviata su display 10, nessuna password salvata, cleanup pulito. Fix audit
  `cc32238`: `credential_success` viene persistito in `CredentialAttempt`
  (`False` per AUTHFAIL, `True` per access granted) tramite campo additivo
  `SensorEventIn.credential_success`; test shipper e ingest aggiunti. Rerun
  live: `credential_success=true` verificato in DB, `images_removed=true`,
  cleanup pulito, stack condiviso 20→20.
- **Triage statico (K4)**: nessuna compilazione/esecuzione; test AST
  impediscono import di processi nel modulo; report C++ non usa `clean`.
  Corretto falso positivo IOC `calc.add` come dominio (solo literal di
  stringa per i sorgenti).
- **Preflight VM (K3b)**: endpoint read-only, nessun comando/VM creati;
  profili VM esplicitamente `not available` senza KVM/risorse.
- **UI (K5)**: nuovi contenuti resi con `escapeHtml`/`textContent`; dialog
  timeline legge via `apiFetch` autenticato (nessun URL API senza token);
  errori isolati per pannello con Retry, tab operations con ruoli ARIA e
  tastiera (Arrow/Home/End), skip link, Escape chiude i dialog e riporta il
  focus; browser smoke reale Edge con 10 check verdi: 0 errori console/pagina,
  nessun segreto nel DOM, viewer 403.
- **Backup/restore (K6)**: GPG AES256 con passphrase in file separato 0400
  mai inclusa nel bundle; checksum verificati; il drill conferma assenza di
  plaintext nei `.gpg`. Il backup configurazione contiene `.env` cifrato:
  proteggere la passphrase come segreto separato.
- **CI (K8)**: secret scan su 183 file tracciati (0 finding, solo
  file:riga:regola); SBOM CycloneDX 1.5; compose config valido; default
  loopback invariati; suite finale 276 unit passati/2 skipped e 55 integration
  passati; audit dipendenze rosso per SK-10 (riverificato 2026-12-25).
- **Cleanup risorse e failure (audit finale)**: `69e7edf` elimina il file
  temporaneo `upload-*` locale dopo upload S3 riuscito; `4575f97` esegue
  rollback e cancellazione di compensazione dell'oggetto se audit/commit del
  job fallisce; `3a42220` sostituisce gli assert globali sullo stack condiviso
  con `cleanup_evidence`, che fallisce solo per risorse proprie (`leftovers`,
  `own_running`) e registra variazioni esterne; il probe RDP rimuove prima i
  container e poi le immagini e verifica `images_removed`. Test: 6 nuovi
  unit di regressione.
- **Limiti upload, concorrenza e oggetti orfani (follow-up 2026-12-25)**:
  `7b62874` allinea il limite body dell'upload analysis (64 MiB) tra middleware
  API e nginx di sviluppo senza allargare il limite JSON di 64 KiB, e applica
  il rate limit API (60/min per IP client) all'upload admin; `5f1c309` limita a
  `FILE_ANALYSIS_MAX_CONCURRENT=2` le analisi concorrenti per processo;
  `26cf138` rimuove il file temporaneo `upload-*` anche su cancellazione/
  errore e riconcilia oggetti orfani con chiave API oltre la grazia in storage
  locale e S3 con delete verificato, audit `retention.analysis_orphan.delete` e
  metrica `reason="orphan"`. Test: 9 nuovi unit (5 upload limiti, 1 cleanup
  upload, 1 concorrenza, 2 retention orfani) + test ops aggiornato; unit 276
  passed/2 skipped, integration 55 passed; probe S3/MinIO follow-up exit 0
  (`shared_stack` 24→24, cleanup pulito, immagine MinIO temporanea rimossa).
  Residui: quota applicata dal ciclo retention orario (non admission control),
  semaforo per processo, nessun benchmark di esaurimento oltre T1.
- **Import Python 3.11**: `app/core/metrics.py` usava `Optional[float]`
  senza import; su Python 3.11 (immagine di produzione) l'import di
  `app.main` falliva con `NameError`, mascherato da Python 3.15 locale.
  Corretto in `f5af8e6` (`from __future__ import annotations` + import),
  verificato con import in container Python 3.11.18 e test
  `test_metrics_runtime_compat.py`.
- **Hardening upload/analisi/storage (pass 2026-12-25, commit `0454115`,
  `a148853`, `ca1965a`, `00cc4e8`)**:
  - `0454115` sposta il parsing multipart dentro l'endpoint, dopo auth e rate
    limit, con `request.form(max_files=1, max_fields=4)` e `form.close()` in
    `finally`; FastAPI non legge più il body prima delle dependency. Aggiunge
    validazione `Content-Length` non numerico (400) e
    `proxy_request_buffering off` in nginx. Test: `test_upload_limits.py` (11)
    coprono 64 KiB/64 MiB esatto/oltre, viewer 403 e 61ª richiesta 429 senza
    consumo del body, raw ASGI oversized, OpenAPI multipart e nginx.
  - `a148853` usa un `ThreadPoolExecutor` con `max_workers` uguale a
    `FILE_ANALYSIS_MAX_CONCURRENT` (oltre al semaforo) così un timeout non
    lascia thread orfani a superare il limite; claim/finalize usano UPDATE
    condizionali (`status != 'deleted'`) così un delete admin durante
    l'analisi non viene sovrascritto né rilancia l'outbox. Test:
    `test_analysis_concurrency.py` (4) e `test_analysis_race.py` (1).
  - `ca1965a` rende `is_token_blacklisted` fail-closed su errore Redis
    (richiesta autenticata 401 invece di 500) e `blacklist_token`
    best-effort con warning senza loggare il valore; test
    `test_redis_fail_closed.py` (2).
  - `00cc4e8` gestisce `ValueError` di `os.path.commonpath` (path
    cross-drive Windows) in `_within_root`, restituendo `ObjectStoreError`
    invece di un 500 inatteso; test `test_kraken_security_hardening.py` (4:
    delete fuori root, key traversal, cross-drive, RBAC analyst).
  - Test mirati: 89 passed (21,83 s); suite completa unit 301 passed,
    2 skipped (53,97 s), integration 55 passed (16,39 s); secret scan 0
    finding; `nginx -t` su container disposable OK; `pip_audit` resta exit 1
    per Pillow 13.0.0; benchmark post-fix e rerun MinIO exit 0.

### Finding aperti / residui

| ID | Severità | Oggetto | Dettaglio | Stato |
|---|---|---|---|---|
| **SK-10** | Moderate (GHSA advisory) | `pillow` 13.0.0 transitivo | `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940` (OSV/GitHub: pubblicata 2026-12-22T00:26:04Z, CWE-190, CVSS v4 `AV:L/AC:H/AT:P/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`): range affetto `0 < 13.1.0`; advisory verificata 2026-12-26: `last_affected 13.0.0`, `Patched versions None`, `Fix Versions` vuoto; `pip index versions pillow` LATEST 13.0.0, JSON PyPI 13.1.0 HTTP 404; upstream PR `python-pillow/Pillow#10641` commit `f1d7ae17` mergiato 2026-11-27. Transitiva via `reportlab==4.2.0` (`Requires-Dist: pillow >=9.0.0`); il codice Kraken non importa `PIL`/`ImageMath` direttamente e non decodifica TIFF, ma `reportlab/lib/utils.py` importa `from PIL import Image` e l'import di `reportlab.platypus` carica `PIL`/`PIL.Image` (verificato sul wheel 4.2.0 e nel venv locale con reportlab 5.1.0; `PIL.ImageMath` non caricato). ReportLab genera solo PDF testuali; impatto SIGFPE in `ImageMath` su TIFF mode I craftato. | **Chiuso (2026-12-28)** — risolto in `648a4dd` rimuovendo ReportLab/Pillow e `pil_guard.py`: i PDF usano il writer stdlib `app/services/pdf_writer.py` (nessun import `PIL`/`reportlab`), `pip-audit -r requirements.txt` exit 0, SBOM 81 componenti senza `pillow`, test unit/integration e CI `Kraken Build & Test` PASS; nessuna soppressione o accettazione del rischio. Testo seguente storico della fase aperta: **aperto, rischio residuo**: nessuna fix installabile; nessuna soppressione, `pip_audit` exit 1. Mitigazione temporanea non fuorviante: nessun input immagine/TIFF è esposto ai report Kraken e `ImageMath` non è usato, ma la dipendenza vulnerabile è richiesta e importata transitivamente; il gate resta FAIL. Chiusura esatta: pubblicazione di `pillow>=13.1.0` con wheel compatibile Python 3.11, pin in `requirements.txt` compatibile con `reportlab==4.2.0`, rebuild ambiente/container, SBOM, `pip_audit` exit 0 e test verdi; in alternativa accettazione formale del rischio firmata dal proprietario; mitigazione 2026-12-28 (`63fffec`): `app/core/pil_guard.py` neutralizza `PIL.ImageMath` prima di reportlab; test subprocess bloccato `INT32_MIN / -1` + PDF generato passato in venv e container `aegis-kraken:local`; finding e gate restano FAIL finché non c'è la fix 13.1.0 o accettazione firmata |
| **SK-11** | Info (accettato) | Redazione comandi | Redazione lessicale best-effort: possono sfuggire segreti con encoding/opzioni non previste. | Mitigato, limite documentato |
| **SK-12** | Info (chiuso) | Timeline/UI contract | Item timeline erano piatti mentre la UI leggeva `data`: dettagli vuoti nel dialog. | Corretto (`7127f28`), test unit + browser reale |
| **SK-13** | Low (chiuso) | IOC sorgenti C/C++ | `calc.add` classificato come dominio IOC. | Corretto (`698e6dc`), test dedicato + browser |
| **SK-14** | Low (risolto lato repository il 2026-12-30; restano gate E2E esterni) | Compose Kraken confezionato | `packaging/server/kraken/docker-compose.yml` passava solo `KRAKEN_OBJECT_STORE_BACKEND` e non le variabili S3; il servizio RDP non aveva `cap_drop: ALL`. | **Aperto da verificare E2E**: diff integratore su `feat/packaging-ci` (`0333aa0` aggiunge le 7 env `KRAKEN_OBJECT_STORE_S3_*` → `OBJECT_STORE_S3_*` con default in `kraken-env.sh` e README; RDP `cap_drop: ALL` + `cap_add: CHOWN, DAC_OVERRIDE, FOWNER, KILL, SETGID, SETUID`; `28a92a9` aggiunge test di contratto) rivisto: mapping coincide con `app/core/config.py`, allowlist RDP presente. Prove integrator: container RDP up, `xrdp` ascolta, `xrdp-sesman`/`xrdp-sesrun` creano sessione. **Non verificati**: login completo Xorg/XFCE (immagine locale senza Xorg, non ricostruita dal commit), round-trip S3 reale sul pacchetto, clean install/upgrade/uninstall. Aggiornamento 2026-12-30: il compose confezionato è stato chiuso lato repository nella corsia Kraken (servizio `aegis-kraken-backup`, pass-through S3 a API e backup, mount status read-only `0640`/GID, passphrase `postinst`, `Dockerfile.backup` compatibile classic builder, finestra Windows standalone S3, test statici 9 passed, config base/overlay valida, prova container reale `640 0:1000` leggibile da UID 1000). Restano esterni clean install/upgrade/uninstall, round-trip S3/MinIO sul pacchetto e login Xorg/XFCE; dettagli in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md` e `docs/KRAKEN_CLAIM_MATRIX.md`. Aggiornamento 2026-12-26: il compose di sviluppo Kraken-owned passa ora `OBJECT_STORE_BACKEND`/`OBJECT_STORE_S3_*` anche a `kraken_backup` (`b57dca7`, test + `docker compose config`). Handoff preciso in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; nessun file condiviso modificato da questa corsia |
| **SK-15** | Low (mitigato, residuo limite) | Concorrenza analisi file | Il worker recupera al massimo 20 job per ciclo; l'upload API admin crea un task fast-path aggiuntivo per richiesta. Fix `7b62874`: upload body 64 MiB e rate limit 60/min per IP client; `5f1c309`: semaforo `FILE_ANALYSIS_MAX_CONCURRENT` default 2 per processo; `0454115`: parsing multipart dopo auth/rate limit e nginx streaming; `a148853`: `ThreadPoolExecutor` bounded a `max_workers=2` così il timeout non lascia thread oltre limite, e UPDATE condizionali contro race delete; `ca1965a` Redis fail-closed; `00cc4e8` boundary path. Limiti compensativi: timeout 30 s, container 1 CPU/1 GiB/300 pids, quota storage 5 GiB applicata dal ciclo retention orario (non admission control); il semaforo/executor è per processo. | **Mitigato, residuo limite**: benchmark post-fix `f1da2eb` con 4/4 upload concorrenti completati e test unitari timeout/race verdi; nessun test di esaurimento oltre T1; valutare coda/limite distribuito se il carico admin cresce |
| **SK-16** | Low (chiuso) | Upload analysis bloccato a 64 KiB | Nonostante `FILE_ANALYSIS_MAX_BYTES=64 MiB`, middleware body (64 KiB) e nginx (64k) rifiutavano upload oltre 64 KiB; il rate limit upload admin non era effettivo. | Corretto (`7b62874`): esenzione upload nel middleware fino a max+64 KiB, location nginx 65m, `@limiter.limit` sull'endpoint; `0454115` completa il fix con parsing post-auth/limiter, `proxy_request_buffering off` e test `test_upload_limits.py` (64 MiB esatto, oltre limite, 60/61 richieste, viewer 403 senza body) |
| **SK-17** | Low (chiuso) | File temporanei e oggetti orfani | Upload cancellato lasciava `upload-*`; oggetti orfani senza riga DB (crash/compensazione fallita) mai reclamati. | Corretto (`26cf138`): cleanup in `finally` e riconciliazione oggetti orfani con chiave API oltre grazia in storage locale/S3, delete verificato, audit/metrica; test `test_upload_cleanup.py` (5) e `test_retention_k2.py` (18: grazia, delete non verificato, listing failure, paginazione, audit/metriche, ciclo completo) |
| **SK-18** | Low (chiuso) | Parsing multipart prima di auth/rate limit | FastAPI leggeva/parsava il body multipart prima delle dependency: un viewer/unauth o la 61ª richiesta oltre rate limit spoolava fino a 64 MiB prima di 403/429; nginx bufferizzava l'intero upload. Precondizione: client autenticato o meno che invii body fino a 64 MiB. | Corretto (`0454115`): `request.form(max_files=1, max_fields=4)` dentro l'endpoint dopo auth e limiter, `form.close()` in `finally`, `Content-Length` non numerico 400, `proxy_request_buffering off` in nginx di sviluppo; `openapi_extra` multipart preservato. | `test_upload_limits.py` 11 passed (ASGI raw senza `receive`, 64 MiB esatto/oltre, malformed Content-Length, 60+61ª 429, viewer 403); `nginx -t` disposable exit 0 |
| **SK-19** | Low (chiuso) | Timeout analisi non fermava il thread | `asyncio.wait_for` annullava il future ma il thread di analisi continuava: più timeout potevano superare `FILE_ANALYSIS_MAX_CONCURRENT` (2) e consumare CPU/memoria oltre il limite. | Corretto (`a148853`): `ThreadPoolExecutor` con `max_workers=limit` condiviso per limite; il semaforo resta per loop; terzo job in attesa dopo timeout di 2 job non esegue e viene elaborato dopo `release`. | `test_analysis_concurrency.py` 4 passed: 4 job con max attivo 2, errore rilascia slot, timeout con executor bounded e terzo job in attesa, lease error rilascia slot |
| **SK-20** | Low (chiuso) | Race delete admin vs worker | Un delete admin durante l'analisi poteva essere sovrascritto dal worker con `completed`/`failed`, e il worker poteva rilanciare `enqueue_detonation_event` su un job cancellato. | Corretto (`a148853`): claim con `status.notin_(('deleted','completed'))`; finalize con `WHERE status != 'deleted'`; refresh/commit chiude la transazione di lettura prima dell'analisi; enqueue solo se update rowcount e `completed`. | `test_analysis_race.py` 1 passed: delete durante analisi mantenuto `deleted`, storage_path/report cancellati, audit delete presente, nessuna risurrezione |
| **SK-21** | Low (chiuso) | Redis down su token blacklist/blacklist | Un errore Redis in `is_token_blacklisted`/`blacklist_token` produceva 500 su request/login/refresh/logout invece di degradare in modo sicuro. | Corretto (`ca1965a`): `is_token_blacklisted` fail-closed `True` su eccezione; `blacklist_token` best-effort con warning e solo `type(exc).__name__`; logout non fallisce. | `test_redis_fail_closed.py` 2 passed: richiesta autenticata con Redis rotto -> 401, logout/blacklist non solleva |
| **SK-22** | Low (chiuso) | `commonpath` cross-drive Windows | `os.path.commonpath` su path di drive diversi solleva `ValueError`, producendo 500 non gestito in validazione/delete storage locale. | Corretto (`00cc4e8`): helper `_within_root` con try/except -> `False`, `ObjectStoreError` in `_safe_local_path` e `LocalObjectStore.delete`. | `test_kraken_security_hardening.py` 4 passed: delete fuori root, key traversal, cross-drive Windows, RBAC analyst su upload/delete |
| **SK-23** | Low (chiuso) | Plugin id e path traversal | `PluginManager.install_plugin`/`_load_user_plugins` accettavano qualsiasi `pid` come nome directory; un id `../...` poteva far caricare/eseguire un `__init__.py` fuori da `DATA_DIR/plugins` (admin o manifest manipolato). | Corretto (`1d39d97`): allowlist `^[a-z0-9][a-z0-9_-]{0,63}$` in install/load/activate, verifica `resolve()`/`is_relative_to(PLUGINS_DIR)`, manifest non-dict scartato, endpoint `POST /plugins/{pid}/install` risponde 422 su id non valido. | `test_plugin_security.py` 5 passed: allowlist, install rifiutato senza scrivere manifest, manifest con id traversal ignorato senza eseguire il file, attivazione con path fuori root bloccata, endpoint 422 |
| **SK-24** | Low (chiuso) | Native lab connessioni/TTL/stop race | Il runtime lab non limitava le connessioni concorrenti né aveva TTL; `/lab/stop` leggeva `was_running`/`run_id` fuori dallo snapshot e due stop potevano duplicare l'ingest; un run scaduto restava `running` in DB. | Corretto (`92ddd8e`, `8146dde`, `4bc30f5`): cap globale 64 e per listener 16 con chiusura immediata e contatori; watchdog TTL 900 s con stop `expired`; snapshot eventi/run sotto lock; claim/release finalization e riconciliazione `expired`/`aborted` con ingest una sola volta; budget totale 3 s per HTTP head (blocca trickle/slowloris, testa incompleta = `tcp_probe`, nessuna risposta 200 e nessuna assertion soddisfatta); `os`/nome/IP host HTML-escaped; allowlist nome template contro path traversal; `isolation` esplicito in `/lab/templates` e `/lab/status` (`guest_isolation=false`, `network_namespace_isolation=false`, `filesystem_isolation=false`, `shared_host_loopback=true`, `host_process_access=false`, `cpu_ram_storage_limits=false`, `reset`); warning aggiornato (in-process, nessuna guest isolation, non sostituto VM). | `test_lab_wave7.py` 24 passed (10 nuovi rispetto al passaggio precedente più 1 di `2bb999e`: template path traversal, HTTP trickle/timeout, HTML escape, stop/reset con connessione attiva, dichiarazioni API isolation/managed VM, assert completo `ISOLATION` in `/lab/start` e `/lab/status` running) |
| **SK-25** | Low (chiuso) | Preflight VM fuorviante e side effect | Su host con KVM/risorse il preflight dichiarava i profili high-interaction/dynamic `available` senza runtime VM; `_free_disk_bytes` creava `DATA_DIR`. | Corretto (`5690d34`, `ab68c66`): `runtime_implemented=false`, profili sempre `not available` con motivo provisioning/egress non verificato, misura disco read-only sull'antenato esistente; `analysis-capabilities` espone `managed_vm_profiles` e il motivo nell'engine detonation senza fallback a native lab/statico; `analysis.html`/`analysis.js` mostrano `#analysis-managed-vm` con `textContent`. | `test_vm_preflight_k3b.py` 6 passed (KVM simulato → host ready ma profili `not available`; nessuna creazione `DATA_DIR`); `test_analysis_engines.py` verifica `managed_vm_profiles`, reason e assenza fallback e lockout con detonation http/cape esterna (`2bb999e`); `test_ui_k5.py` verifica l'elemento UI |

Nessun nuovo Critical/High introdotto nelle modifiche esaminate; i fix
dell'audit e del follow-up chiudono leak di file/oggetti, false credenziali
RDP e problemi Kraken-owned di upload/concorrenza/race/fail-closed path.

### Aggiornamento 2026-12-26

Pass di hardening Kraken-owned su codice `52698c3`: SK-23 plugin id/path
traversal (`1d39d97`), SK-24 limiti/TTL/riconciliazione native lab (`92ddd8e`,
`8146dde`), SK-25 preflight VM onesto/read-only (`5690d34`), contratto
`coverage` del triage statico e `.cpp` vuoto `unsupported` (`9d866d4`),
backup/restore S3 con manifest/checksum/prefisso verificati (`ef86a82`).
Nessun segreto stampato dall'helper backup; credenziali MinIO solo via env e
non presenti negli archivi cifrati. Evidenza 2026-12-26: unit 323 passed/2
skipped, integration 55 passed, secret scan 184 file 0 finding, K2 reale
Postgres/Redis e K2 S3/MinIO exit 0, K6 backup/restore con MinIO exit 0
(`kraken_s3_*.tar.gz.gpg` verificato, RTO 11,036 s, cleanup pulito, stack
22→22), K5 browser smoke 10 check, `Dockerfile.backup` costruito e boto3
1.28.12 verificato, immagine MinIO rimossa. `pip_audit` resta exit 1 per
Pillow 13.0.0 (riverificato 2026-12-26).

Restano rischi già accettati (SK-04 Docker socket nel broker/controller;
decoy esposti solo in rete lab), il limite dichiarato del native lab (nessun
isolamento OS/CPU/RAM/storage), il gap packaging SK-14 (diff integratore
`0333aa0`/`28a92a9` rivisto con mapping corretto; `Dockerfile.backup` include
l'helper; il compose di sviluppo Kraken ora passa `OBJECT_STORE_BACKEND` e
`OBJECT_STORE_S3_*` a `kraken_backup` (`b57dca7`), mentre il compose
**confezionato** non passa ancora l'env al servizio backup (richiesta 2);
manca la verifica E2E su pacchetto ricostruito: S3 reale, login completo
Xorg/XFCE, clean install/upgrade/uninstall; handoff in
`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, file condivisi non modificati da
questa corsia) e il finding dipendenza SK-10 (audit rosso riverificato
2026-12-26, 13.1.0 non pubblicata, patched None; Pillow è importata
transitivamente come `PIL`/`PIL.Image` via reportlab, `PIL.ImageMath` non
caricato). S3/MinIO reale, backup S3
reale, benchmark T1 post-fix (`f1da2eb`; non rieseguito il 2026-12-26), RDP
live e test mirati sono stati verificati; la review indipendente sul tree
congelato, il clean install/join di suite, l'E2E suite/SSO/failure
isolation/cockpit, lo screen reader reale, le prove VM/K3b/K4b/CAPE, K8s/HA,
audit dipendenze e workflow CI condiviso restano gate aperti: Kraken non è
dichiarato GA-ready.

### Aggiornamento 2026-12-26 — contenimento lab, profili VM, backup Compose, Pillow

- **Contenimento native lab** (`4bc30f5`): audit della superficie (bind,
egress, filesystem, processi host, risorse, reset) in `docs/KRAKEN_LAB.md`.
Bind solo `127.77.0.x` condivisi con il loopback host (nessuna network
namespace); runtime senza import/call di rete in uscita, filesystem o processi
(AST test); HTTP head con budget totale 3 s e testa incompleta trattata come
`tcp_probe` senza risposta; escape HTML dei campi visualizzati; nomi template
validati; metadati `isolation` completi in `/lab/templates` e `/lab/status` e
warning che esclude claim di guest isolation; stop cancella handler attivi e
consente restart. `test_lab_wave7.py` 23 passed. **Guest isolation/escape/high-
interaction restano BLOCKED** su host KVM dedicato: requisiti e matrice prove
in `docs/KRAKEN_VM_RUNTIME.md`; nessun container dichiarato sostituto.
- **Profili VM in API/UI** (`ab68c66`): `/ops/analysis-capabilities` espone
`managed_vm_profiles`; l'engine detonation esplicita worker/CAPEv2 esterno,
stato `not available` del profilo gestito e assenza fallback; la pagina analisi
mostra il motivo via `#analysis-managed-vm`. Test preflight 6 + capabilities/UI.
- **Backup S3** (`b57dca7`): compose di sviluppo passa `OBJECT_STORE_*` a
`kraken_backup` (`docker compose config` verificato con env fittizie; test
compose 4 passed); K6 rieseguito con MinIO disposable
(`kraken-k6drill-b52d046f-*`): exit 0, 4 archivi (DB 4.299 B, config 395 B,
storage 270 B, S3 565 B), backup 16,994 s, restore 11,844 s, oggetto S3 27 B
con SHA-256 e riga DB, `secrets_in_logs=false`, cleanup pulito, stack 22→22,
immagine MinIO rimossa. `test_object_store_backup.py` 10 passed (errore client
inatteso senza stampa chiavi/segreti). Il compose confezionato resta a carico
di Packaging/CI (richiesta 2 aggiornata).
- **Pillow** (SK-10): OSV/GitHub confermano `GHSA-rr9w-vmjp-9cg9` /
`CVE-2026-137940` (pubblicata 2026-12-22T00:26:04Z, `last_affected 13.0.0`,
`Patched versions None`), `pip index` LATEST 13.0.0, PyPI 13.1.0 HTTP 404,
`pip_audit` exit 1. Verificato che `reportlab==4.2.0` richiede
`pillow>=9.0.0` e che `from reportlab.platypus import SimpleDocTemplate,
Paragraph` carica `PIL`/`PIL.Image` (non `PIL.ImageMath`) sia dal wheel 4.2.0
sia nel venv locale (reportlab 5.1.0); il codice Kraken non usa `ImageMath` né
accetta immagini/TIFF nei PDF, ma il finding resta **FAIL** e non soppresso.
- **Verifica locale** sul codice `b57dca7`: `SKIP_PIP_AUDIT=1 ci_check.sh` exit
0 (unit 330 passed/2 skipped in 60,10 s, integration 55 in 15,93 s, secret
scan 184 file 0 finding, compose config, SBOM 33 componenti);
`pip_audit -r requirements.txt` exit 1 solo Pillow; `git diff --check` e
`ws_check.sh d` ok. Restano gate esterni/bloccati: clean install/join, E2E
suite/SSO/failure isolation/cockpit, screen reader, VM/K3b/K4b/CAPE, K8s/HA,
packaging SK-14, review indipendente, workflow CI condiviso.

### Aggiornamento 2026-12-26 — restore cross-host, RPO e wording triage

- **Backup/restore portabile e cross-host** (`c44e0d7`, `981f021`): i sidecar
  `.sha256` registrano solo il basename dell'archivio; `restore.sh` verifica
  dalla directory dell'archivio e usa il fallback legacy solo per sidecar
  legacy (un sidecar basename con hash errato fallisce chiuso; verificato con
  test negativo `archive.gpg: FAILED` e positivo `OK`). K6 eseguito su due
  stack Docker isolati (`kraken-k6drill-79deccdf-*` → `...1d942531-*`):
  backup 16,635 s, restore 15,293 s, 4 archivi, stack A distrutto prima del
  restore, stack B con rete/volumi/porte/credenziali DB/MinIO diverse e bucket
  vuoto, conteggi/file/oggetto S3 27 B verificati, `secrets_in_logs=false`,
  cleanup pulito, stack 20→20, MinIO rimosso. È un secondo stack isolato sullo
  stesso demone Docker, non un host fisico separato: il restore su host
  fisico/Windows pulito e volumi grandi resta da provare. `Dockerfile.backup`
  include il cron giornaliero 02:00: target RPO ≤24 h con run riuscito, RPO
  non misurato (`rpo_seconds=null`) e nessun alert automatico sui fallimenti;
  il target è valido solo con monitoraggio operativo.
- **Boundary lab e profili VM** (`2bb999e`): test aggiuntivi verificano
  `ISOLATION` completo e warning su `/lab/start` e `/lab/status` running; con
  detonation esterna `http` o `cape` configurata l'engine è available ma
  `managed_vm_profiles` e preflight restano `not available`
  (`runtime_implemented=false`) senza fallback. Nessun cambiamento al gate
  high-interaction: resta **BLOCKED** su host KVM dedicato.
- **Triage statico** (`24bddf4`): per assenza di indicatori in controlli
  dichiarati `next_step` dice "do not treat as benign" (sorgenti C/C++ e
  testo), evitando di suggerire che non serva altro; il giudizio resta
  tecnico/lessicale, mai `clean` o benigno.
- **Verifica locale** sul codice `981f021`: `SKIP_PIP_AUDIT=1 ci_check.sh`
  exit 0 (unit 334 passed/2 skipped in 63,77 s, integration 55 in 16,56 s,
  secret scan 184 file 0 finding, compose config, SBOM 33 componenti); test
  mirati 46 passed; `pip_audit -r requirements.txt` exit 1 solo Pillow 13.0.0
  (FAIL, nessuna soppressione); `ws_check.sh d` e `git diff --check` ok.
  Restano aperti/bloccati: clean install/join, E2E suite/SSO/failure
  isolation/cockpit, screen reader, VM/K3b/K4b/CAPE, K8s/HA, packaging
  SK-14, review indipendente/workflow CI condiviso, Pillow; Kraken non è
  dichiarato GA-ready. Configurazione e acceptance criteria per la futura
  integrazione sono in `docs/KRAKEN_CI_RELEASE.md` §Integrazione futura.

### Aggiornamento 2026-12-26 — backup status/RPO osservabile, failure-mode restore, lockout VM

Codici verificati: `a2ab8a7` (stato backup/RPO, restore fail-closed, test),
`91feab6` (drill K6 esteso), `f99df51` (regressione KVM-ready/lockout).

- **Superficie API**: `GET /api/v1/ops/backup-status` è read-only, richiede
  `ops:read` (401 senza auth, 403 senza permesso) e non espone operazioni di
  backup/restore né path arbitrari. La risposta contiene stato, motivo
  d'allarme, età/target RPO, copertura, nomi archivi, SHA-256, timestamp,
  stage/codice errore redatto; nessun segreto, stack trace o contenuto di
  archivio. File stato mancante o JSON non valido produce `never_run` o
  `invalid` con `alert=true`, mai `ok`; il parser non esegue comandi né
  valuta contenuto come codice.
- **Stato backup**: `backup_status.py` scrive il JSON con rename atomico e
  permessi `0600`; `record-success` valida archivi, dimensione, sidecar e
  copertura prima di scrivere; `record-failure` conserva `last_success` e
  registra solo stage/codice errore. `backup.sh` usa staging sotto
  `BACKUP_DIR` e `on_exit` pulisce lo staging; un archivio/checksum mancante o
  manomesso è `invalid` (exit 4/`alert=true`), non un successo parziale.
  `check --verify-content` ricalcola gli SHA-256; il default verifica
  sidecar/dimensione. I test iniettano stringhe segrete in passphrase,
  password DB/S3 e verificano assenza in stato/log (`secrets_in_logs=false`).
- **Rischio residuo stato/alert**: il file contiene metadati operativi
  (nomi archivi/hash/timestamp) non segreti ma utili a fingerprint; va
  protetto da mount/permessi (handoff Packaging in
  `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`). CLI/API sono un segnale
  d'allarme, non un trasporto di notifica: non c'è email/pager configurato.
  L'RPO produttivo nel tempo resta da misurare in esercizio; il drill
  verifica stato, età, checksum e copertura, non l'RPO storico.
- **Restore fail-closed**: `restore.sh` verifica checksum, decrittografia e
  contenuto di tutti gli archivi (incluso `object_store_backup.py validate`
  per manifest/oggetti S3, senza client S3) prima di modificare DB, file o
  bucket. Il DB viene ripristinato con `psql -v ON_ERROR_STOP=1
  --single-transaction`; un errore SQL annulla la transazione e preserva righe
  e schema. File e S3 vengono applicati dopo il DB; l'import S3 ricontrolla
  manifest/bucket/prefisso/checksum e carica solo dopo la validazione. Il
  sidecar portabile con hash errato fallisce chiuso; il fallback legacy resta
  limitato ai sidecar con path assoluto. Il drill su stack B ha verificato
  checksum manomesso, DB non disponibile, SQL parziale con rollback, S3 non
  disponibile + retry, `secrets_in_logs=false`, cleanup pulito. **Limiti**:
  DB/file/S3 non sono atomici tra loro; volumi grandi, interruzione durante
  upload S3, versioning/object lock e host fisico separato/Windows pulito non
  sono provati. L'operatore deve risolvere la causa e rieseguire il restore
  con gli stessi archivi; il DB torna allo stato del backup, non a metà dump.
- **Lab/VM**: la regressione `f99df51` simula host Linux KVM-ready con RAM e
  disco sufficienti e verifica che `managed_vm_profiles` resti `not
  available` (`runtime_implemented=false`, motivo esplicito, fallback `none`)
  e che `POST /ops/analysis-jobs` con `kraken,detonation` risponda 400 `not
  configured` senza ricadere nel native lab. Non è stata eseguita alcuna VM,
  guest, CAPE o prova di escape: il gate guest isolation/high-interaction
  resta **BLOCKED**; acceptance negative operative in
  `docs/KRAKEN_VM_RUNTIME.md`.
- **Pillow/supply chain**: riverifica finale invariata — `pip_audit -r
  requirements.txt` exit 1 con `pillow 13.0.0` CVE-2026-137940 /
  GHSA-rr9w-vmjp-9cg9, `Fix Versions` vuoto, `pip index versions pillow`
  LATEST 13.0.0, PyPI 13.1.0 HTTP 404; `pip check` nessun requisito rotto;
  import locale `PIL`/`PIL.Image` 13.0.0 con `PIL.ImageMath` non caricato.
  Finding **FAIL/aperto**, nessuna soppressione; serve `pillow>=13.1.0`
  pubblicata installabile o accettazione formale del rischio.
- **Evidenza locale**: `SKIP_PIP_AUDIT=1 ci_check.sh` exit 0 sul codice
  `a2ab8a7`/`91feab6`/`f99df51`: unit 363 passed/2 skipped (361,87 s),
  integration 55 passed (13,37 s), secret scan 184 file 0 finding, compose
  config, SBOM 33 componenti; test mirati backup status/scripts/object
  store/analysis verdi; K6 reale exit 0 (`kraken-k6drill-672ead88-*` →
  `kraken-k6drill-55468945-*`): backup 25,195 s, restore 13,756 s, 4 archivi
  DB 4.305 B/config 394 B/storage 271 B/S3 564 B, stato ok/alert false,
  failure-mode tutti come sopra, cleanup pulito, stack 20→20, MinIO rimosso.
  Restano aperti/bloccati: clean install/join, E2E suite/SSO/failure
  isolation/cockpit, screen reader, VM/K3b/K4b/CAPE, K8s/HA, SK-14
  (incluso mount status/alert nel compose confezionato), review indipendente,
  workflow CI condiviso e Pillow; Kraken non è dichiarato GA-ready.

### Aggiornamento 2026-12-26 — triage statico C/C++ e pipeline sensori K3

Ambito: commit `2de4200` (`static_triage.py`, `file_analysis.py`) e `6e46d49`
(`honeypot/runner.py`, `app/api/v1/endpoints/{sensors,ops}.py`,
`app/core/{redaction,metrics}.py`, `app/schemas/schemas.py`,
`app/services/attack_service.py`). Nessuna modifica a frontend Aegis/Kraken,
UI React/JS/TPL, Frontend, Packaging/CI, Compose o workflow release.

- **Triage statico**: il motore resta locale e bounded (2 MiB, 20.000 righe,
  2 s, 100 finding, 500 literal, 2.000 literal scansionati, 50 struttura,
  150 riferimenti network). Il lexer lineare gestisce commenti, stringhe con
  escape/continuazioni, raw string C++ e separatori numerici preservando
  newline e offset; NUL, UTF-16, UTF-8 non valido e costrutti non chiusi
  rendono `partial`/`inconclusive` con motivo. Un errore imprevisto diventa
  report strutturato `status="error"`/`verdict="inconclusive"` e job `failed`
  con report conservato, mai `no_indicators_in_declared_checks`. SHA-256 è
  calcolato sull'intero file in streaming anche quando l'analisi legge solo
  un prefisso. Il modulo non importa processi, filesystem o rete (AST test
  ammette solo `__future__`, `re`, `bisect`, `typing`, `hashlib`, `time`);
  non compila, non esegue e non apre connessioni. Restano limiti lessicali
  dichiarati (niente preprocessore/semantica/format parser) e nessuna prova
  browser/UI in questo passaggio.
- **Pipeline sensori**: il bucket telemetria chiuso `unknown` viene accettato,
  persistito e reso visibile (riga `disabled`, drop/last_error, label
  Prometheus chiusa `unknown`) invece di far rifiutare l'intero snapshot con
  422; un profilo disabilitato/vuoto mantiene il nodo visibile con sei righe
  `disabled`; i sensori rimossi da un report non vuoto vengono eliminati e i
  gauge azzerati. `_enrolled_heartbeat` scarta config non JSON/versione non
  intera senza loggare la chiave e senza fermare il loop telemetria. La
  redazione comandi copre anche Cookie/Set-Cookie, credenziali userinfo in
  URL e `sessionid`/`session_id`/`csrf`/`csrftoken`; `password` e `ntlm_hash`
  non sono inviati a Telegram né serializzati nell'outbox e la timeline
  espone solo presenze e provenienza `observed`/`inferred`/`not_observed`.
  Restano: redazione lessicale best-effort (encoding/header non standard
  possono sfuggire), timestamp per-comando = ora di inserimento riga, nessun
  ricaricamento a caldo del profilo, nessun nuovo test live RDP/browser/guest;
  high-interaction/guest isolation/K3b restano **BLOCKED** su host KVM
  dedicato. I test fixture/socket locali non sostituiscono i gate install/
  join/E2E/SSO/screen reader, che restano non PASS.
- **Pillow/supply chain (riverifica audit attuale)**: `python -m pip_audit -r
  requirements.txt --progress-spinner off` → exit 1, 1 finding `pillow 13.0.0`
  CVE-2026-137940, `Fix Versions` vuoto; `pip index versions pillow` →
  LATEST 13.0.0; PyPI 13.1.0 JSON → HTTP 404; `pip check` → nessun requisito
  rotto. Finding **FAIL/aperto**, nessuna soppressione e nessuna versione
  fixed inventata; serve `pillow>=13.1.0` pubblicata/installabile o
  accettazione formale del rischio.
- **Evidenza locale**: `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash
  services/kraken/scripts/ci_check.sh` → exit 0: compileall, JS syntax,
  secret scan 185 file 0 finding, unit 378 passed/2 skipped (353.35 s),
  integration 55 passed (12.92 s), compose config, SBOM CycloneDX 1.5/33
  componenti; test mirati `test_static_cpp.py` (21), `test_file_analysis.py`,
  `test_analysis_engines.py`, `test_sensor_pipeline_k3.py` (6),
  `test_k3_residuals.py`, `test_sensor_telemetry_k3.py` → 64 passed;
  `pip_audit` come sopra exit 1. Restano aperti/bloccati: Pillow, clean
  install/upgrade/uninstall/join, E2E suite/SSO browser/failure isolation/
  cockpit, screen reader reale, VM/K3b/K4b/CAPE/cyber-range guest, K8s/HA,
  SK-14 packaging, review indipendente e workflow CI condiviso. Kraken non è
  dichiarato GA-ready.

### Aggiornamento 2026-12-27 — Ruff, SBOM transitivo, Compose standalone e Pillow

Ambito: commit `7733406` (Ruff e gate locale), `89d213d` (test backup
indipendenti dall'orologio), `fa68dad` (SBOM transitivo), `bb93df2` (mount
design-tokens nel compose dev), `9e2107c` (smoke lifecycle Compose). Nessuna
modifica a Frontend, Brain, Network, Packaging, `dev`/`main` o workflow CI
condiviso.

- **Ruff/auth perimeter**: rimossi 8 import inutilizzati (`AuditLog` in
  `auth.py`, `get_current_admin`/`get_current_user` in `ops.py`, import nei
  test K3/RBAC/retention); nessun cambio di semantica auth/RBAC/audit.
  `ruff check app tests` → `All checks passed!`; `ci_check.sh` ora esegue lo
  stesso gate prima dei test.
- **SBOM supply chain**: `generate_sbom.py` risolve la closure transitiva da
  `importlib.metadata` con marker/extras, emette componenti `bom-ref`,
  dipendenze root e grafo; registra `kraken:sbom:unresolved_metadata`.
  Evidenza 2026-12-27: 83 componenti, 84 entry di dipendenza, edge
  `reportlab→pillow`, `pillow 13.0.0` visibile, `missing_versions=[]`;
  `unresolved_metadata` locale (venv parziale) =
  `aiofiles, faker, hiredis, httptools, impacket, watchfiles, websockets`.
  In un ambiente completo la lista deve essere vuota; la visibilità SBOM non
  chiude il finding Pillow.
- **Compose dev standalone**: `services/kraken/docker-compose.yml` monta
  `../../frontend/src/lib/design-tokens.json:/app/design-tokens.json:ro` e
  imposta `DESIGN_TOKENS_PATH=/app/design-tokens.json` (il file è obbligatorio
  a import-time; senza mount il container API falliva). Lo smoke
  `k2_compose_lifecycle.py` (exit 0) su `kraken-compose-19c1016d` ha
  verificato health, migrazione 0009, setup admin monouso, upload C++
  `complete`/`no_indicators_in_declared_checks`/`source_cpp`, report
  strutturato con SHA-256 e summary, audit `analysis_job.create`, storage 200,
  recreate API con persistenza e `alembic_version=0009`, cleanup pulito e
  stack condiviso non modificato (23→24 per container esterni
  `brain-gate-*`). Credenziali di prova casuali non loggate; nessun mount
  host condiviso (directory dati temporanee). Limiti: non è install pacchetto
  `.deb`/`.msi`, non è upgrade di versione/rollback, non è join suite/SSO/
  E2E/guest isolation.
- **Stabilità test backup**: `test_backup_status.py` usa ora un orologio
  deterministico (fixture + offset) invece dell'ora corrente; due test
  fallivano dopo 24 h dal timestamp fisso 2026-12-26. Nessuna modifica alla
  logica RPO/fail-closed di produzione; 15 test mirati passati.
- **Pillow/supply chain (riverifica 2026-12-27)**: `python -m pip_audit -r
  requirements.txt --progress-spinner off` → exit 1, 1 finding `pillow 13.0.0`
  CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9, `Fix Versions` vuoto; `pip index
  versions pillow` → LATEST 13.0.0; PyPI `13.0.1` e `13.1.0` JSON → HTTP 404;
  OSV `last_affected 13.0.0`; GHSA `vulnerable_version_range <= 13.0.0`,
  `first_patched_version None`; `pip check` → nessun requisito rotto.
  Finding **FAIL/aperto**, nessuna soppressione; serve `pillow>=13.1.0`
  pubblicata/installabile o accettazione formale del rischio firmata dal
  proprietario. `PIL.Image` resta importata transitivamente via reportlab;
  `PIL.ImageMath` non usata dal codice Kraken.
- **Evidenza locale 2026-12-27**: `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash
  services/kraken/scripts/ci_check.sh` → exit 0: compileall, JS syntax,
  secret scan 185 file 0 finding, ruff pass, unit 386 passed/2 skipped
  (429,50 s), integration 55 passed (15,40 s), compose config, SBOM 83
  componenti (84 dependency entries); `test_backup_status.py` 15 passed;
  `k2_compose_lifecycle.py` exit 0; `pip_audit` exit 1 come sopra.
  Restano aperti/bloccati: Pillow, clean install/upgrade/uninstall/join su
  target puliti, E2E suite/SSO browser/failure isolation/cockpit, screen
  reader reale, VM/K3b/K4b/CAPE/guest isolation, K8s/HA, SK-14 packaging,
  review indipendente e workflow CI condiviso. Kraken non è dichiarato
  GA-ready.

### Aggiornamento 2026-12-28 — chiusura SK-10 (Pillow rimossa)

- Commit `648a4dd`: `reportlab==4.2.0` rimosso da `services/kraken/requirements.txt`
  e `app/core/pil_guard.py` eliminato; `app/services/report.py`,
  `app/services/report_pro.py` e il nuovo `app/services/pdf_writer.py`
  generano PDF 1.4 testuali/tabelle in puro standard library senza importare
  `PIL` o `reportlab` (verifica in subprocess in `tests/unit/test_report_pdf.py`).
- Evidenza locale 2026-12-28: 18 test mirati passati (PDF report, escaping,
  SBOM closure, export integration), `ruff check app tests` pulito,
  `pip-audit -r requirements.txt` exit 0 (`No known vulnerabilities found`),
  SBOM CycloneDX 1.5 con 81 componenti / 82 dependency entries senza
  `reportlab`/`pillow`, `missing_versions=[]`; PDF verificati con
  `pypdf`/`pypdfium2` (2 pagine, footer, tabelle). CI PR #52 su `648a4dd`:
  `Kraken Build & Test` PASS inclusi lint, unit, integration, `pip-audit` e
  build immagini. Restano aperti/bloccati solo i gate esterni già elencati
  (clean install/join, E2E suite/SSO, VM/K3b/K4b/CAPE, K8s/HA, SK-14,
  review indipendente); Kraken non è dichiarato GA-ready.

## Aggiornamento 2026-12-30 — gate runtime nativo, outbox, audit retention

- **Runtime QEMU/KVM:** guest agent `/2` (campione `nobody`, limiti PID/file,
  `host_boundary`, `guest_resources`, 7 probe egress, overlay massimo);
  runtime gate v2 13/13, boundary/reset/concorrenza/TTL 35/35 check PASS,
  provider gate in container reale con `/dev/kvm` PASS; overlay Compose
  opt-in e fail-closed di default. Restano esterni guest Windows,
  `high_interaction`, escape/stress su host fisico, contatori firewall e
  review indipendente.
- **Outbox:** `raw.analysis_summary` è opt-in
  (`AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED=false` di default), senza campioni
  binari e con contratto esistente invariato; test di compatibilità parser
  Brain.
- **Audit:** retention a 365 giorni configurabile e registrata; la
  manomissione da parte del DB owner resta possibile, quindi per tamper
  evidence serve export append-only/WORM esterno (nessuna modifica al modello
  di minaccia dichiarata).
- **Backup/packaging:** `BACKUP_STATUS_FILE_MODE` accetta solo `0600`/`0640`
  (fallback `0600`), gruppo configurabile; il passaggio a `0640` è limitato al
  volume read-only montato nell'API; nessun segreto nello status.

## 11. Delta review — 2027-01-01: assessment ibrido e provider nativo

Ambito: modifiche Kraken dopo l'aggiornamento 2026-12-30, cioè layer
`dynamic_assessment.py`, mappatura assessment in `detonation.py` e
`native_detonation.py`, merge/ibrido in `file_analysis.py`, normalizzazione
CAPE e wiring UI/API. Nessun contratto condiviso, dipendenza o workflow CI
modificato.

| ID | Gravità | Posizione | Exploitation path / precondizioni | Fix | Verifica |
|---|---|---|---|---|---|
| **SK-26** | Medium (chiuso) | `app/services/native_detonation.py` (`normalize_native_evidence`, `NativeVMDetonationProvider.collect_evidence`) | Un'evidenza nativa `completed` poteva omettere `runtime_observations`: il controllo `if runtime_in and not deny_by_default` non scattava e il provider la accettava come completata, pur con `isolation.deny_by_default=false`. Inoltre `executed_in_web_process=true` veniva copiato nell'evidenza mentre il risultato top-level restava `false`. Precondizione: runtime gestito buggy/compromesso o payload di evidenza manomesso che omette l'attestazione di isolamento. | `normalize_native_evidence` rifiuta con `DetonationError` un'evidenza che dichiara esecuzione nel web process; `collect_evidence` richiede `isolation.deny_by_default is True` prima di restituire `completed`, altrimenti restituisce `error` con cleanup verificato e nessun verdetto/process tree. | `test_native_completed_evidence_requires_verified_isolation`: evidenza senza `runtime_observations` e con `executed_in_web_process=true` → `STATE_ERROR`, nessun verdetto, cleanup verificato; test normalizzazione aggiornato. |
| **SK-27** | Low (chiuso) | `app/services/dynamic_assessment.py` (`build_hybrid_assessment`) | `dynamic_verdict` passato dal chiamante aveva precedenza su `dynamic_assessment["verdict"]`; un valore raw o stale poteva annullare un aggiustamento fail-closed dell'assessment (es. caller `benign` con assessment `suspicious`, o caller `malicious` con assessment `unknown`). Precondizione: chiamante incoerente o provider legacy; i caller attuali passano valori coerenti. | Quando l'assessment contiene un verdetto valido, `build_hybrid_assessment` lo considera autoritativo; il parametro `dynamic_verdict` resta fallback per report legacy senza assessment. | `test_hybrid_uses_assessed_verdict_over_inconsistent_caller_verdict` (suspicious vs benign e unknown vs malicious); matrice ibrida esistente invariata. |
| **SK-28** | Low (chiuso) | `app/services/dynamic_assessment.py` (`_int_value`), `app/services/detonation.py` (`normalize_cape_report`/`normalize_report`), `app/services/native_detonation.py` (`normalize_native_evidence`) | Valori numerici non finiti (`NaN`, `Infinity`, `-Infinity`) in report CAPE/evidenza nativa non venivano rifiutati: `malscore=-Infinity` produceva raw verdict `benign` con score 0, `NaN`/`Infinity` venivano clampati a 10/100; `severity` non finita poteva sollevare `ValueError` e campi non finiti potevano finire nel report JSON. Precondizione: report provider malformato/corrotto o JSON con costanti non standard; non input diretto non autenticato. | `_finite_float` tratta i non finiti come assenti; malscore/score non disponibile → `raw_verdict=unknown`, `score_available=false`; severità/confidence/weight/durata/timeout non finite omesse; `_int_value` gestisce non finiti/overflow; test su CAPE, nativo e `json.dumps(..., allow_nan=False)`. | `test_non_finite_provider_numbers_are_unavailable_not_benign_or_max`, `test_normalize_native_evidence_ignores_non_finite_scores`; 45 test mirati passed, ruff pulito. |
| **SK-29** | Medium (chiuso) | `app/services/dynamic_assessment.py` (`build_hybrid_assessment`, `classify_signature_item`) | Uno statico `inconclusive` (formato non supportato, analisi parziale o errore) veniva trattato come statico pulito: con dinamico `benign` e processo osservato l'ibrido diventava `benign`/medium invece di `unknown`/low. Inoltre una firma con `alert=true` ma nome/categoria statici (`static_pe_*`, `pe_*`, categoria `static`/`packer`) veniva classificata artifact-only e non conteggiata come segnale comportamentale. Precondizione: report statico inconclusivo o firma CAPE con alert esplicito e metadato statico. | `inconclusive` non rientra più nel ramo "static pulito": l'ibrido resta `unknown`/low con segnale esplicito. `alert=true` rende sempre la firma comportamentale, indipendentemente da nome/categoria. | `test_hybrid_inconclusive_static_with_benign_dynamic_is_unknown` (inconclusivo → unknown, statico assente → benign invariato) e asserzione su firma `alerted_static` in `test_classifies_static_artifact_signatures_from_behavioural_ones`; 72 test mirati passed. || **SK-30** | Low (chiuso) | `app/services/qemu_vm_runtime.py` (`create_session`, `QemuKvmRuntime.__init__`), `app/services/native_detonation.py` (`run_native_detonation`) | `create_session` accettava `timeout_s` `NaN`/`±Infinity`: il controllo `<= 0 or > max_timeout_s` non scattava per `NaN`, lasciando una sessione senza scadenza valida e metadati JSON non finiti. Limiti runtime non finiti (`KRAKEN_NATIVE_VM_TIMEOUT_S=nan`, `TTL_S=inf`, argomenti `max_timeout_s`/`ttl_s`) arrivavano a `preflight_report` (`int(inf)` → `OverflowError`) invece di fallire in modo pulito; in `run_native_detonation` un timeout non finito diventava 0,01 s (timeout immediato) o `inf`. Precondizione: configurazione ambiente/host errata o chiamante interno che passa un timeout non finito; non input diretto non autenticato. | `create_session` rifiuta esplicitamente timeout non finiti; `_env_float` e l'inizializzazione usano il default finito per valori non finiti; `run_native_detonation` tratta timeout/poll interval non finiti come assenti e usa il default configurato (minimo 0,01 s). | `test_runtime_ignores_non_finite_timeout_limits`, `test_runtime_create_session_rejects_non_finite_timeout`, `test_native_non_finite_timeout_falls_back_to_configured_deadline`; 36 test mirati (qemu + nativo) passed, ruff pulito. |

Evidenza 2027-01-01: `pytest tests/unit/test_dynamic_assessment.py
tests/unit/test_native_detonation.py tests/unit/test_file_analysis.py
tests/unit/test_detonation_cape.py tests/unit/test_cape_adapter.py -q
--no-cov` → **72 passed**, 13 warnings, 29.20 s; `ruff check` sui file
modificati → `All checks passed!`. Nessun Critical/High aperto;
SK-26/27/28/29/30 chiusi (SK-30: 36 test mirati qemu/nativo passed). Restano esterni: guest Windows nativo QEMU/KVM (BLOCKED),
`high_interaction`, escape/stress su host fisico, contatori firewall, prova
di isolamento con runtime reale non sostituita dai fake, review indipendente
sul tree congelato e soak 7 giorni reale. Kraken non è dichiarato GA-ready.
