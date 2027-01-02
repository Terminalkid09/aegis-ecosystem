# Kraken 5.0 — ruoli, RBAC, SSO e audit (Fase K1)

Data: 2026-12-25; aggiornato 2026-12-30. Branch: `feat/kraken` / `5.0/par-kraken-deception`. Ambito: solo prodotto Kraken.
Riferimenti: piano operativo Kraken 5.0, `docs/KRAKEN_CLAIM_MATRIX.md`,
`services/kraken/README.md`.

Aggiornamento 2026-12-30: rimosso il backend native Lab (`/api/v1/lab/*` →
404), rimosso `lab:validate`; lo storico `LabRun` resta su `/ops/lab-runs`
(GET `data:read`, POST/finish admin `lab:control`). Aggiunte le route Deception
VM high-interaction:

| Endpoint | viewer | analyst | admin |
|---|---|---|---|
| `GET /ops/deception/vm` | 200 (`ops:read`) | 200 | 200 |
| `GET /ops/deception/vm/{id}/serial` | 403 | 403 | 200 (log seriale one-way, tail bounded 8 KiB) |
| `POST /ops/deception/vm`, `POST /ops/deception/vm/{id}/reset`, `DELETE /ops/deception/vm/{id}` | 403 | 403 | 200/404/409/422/503; audit `deception.vm.start`, `deception.vm.reset`, `deception.vm.stop` |

Evidenza: `tests/unit/test_rbac.py::test_retired_lab_routes_are_gone_and_lab_run_history_stays`
(404 sulle route `/lab/*` e storico `/ops/lab-runs` 200),
`tests/unit/test_deception_vm.py` (RBAC/audit/status/serial admin-only).
Le azioni `lab.start`/`lab.stop` restano solo come storico nei record audit
passati; il backend che le emetteva non esiste più.

Kraken è single-tenant: un deployment, utenti propri. Non esiste un modello
multi-organizzazione né un proprietario per singolo oggetto. L'autorizzazione
è per ruolo e per endpoint; i ruoli sono additivi.

## 1. Ruoli e permessi

Sorgente unica: `services/kraken/app/core/rbac.py`.

| Ruolo | Permessi |
|---|---|
| `viewer` | `ops:read` |
| `analyst` | `ops:read`, `data:read`, `events:export` |
| `admin` | tutti i permessi |

| Permesso | Significato |
|---|---|
| `ops:read` | stato, riepilogo, inventario (campagne, sensori, topologie, capability, statistiche, stato attivazione, stato runtime Deception VM) |
| `data:read` | eventi, job di analisi, report, campioni, run lab storici, container attivi |
| `events:export` | export CSV/JSON/PDF |
| `samples:upload` | upload e avvio di un job di analisi |
| `samples:delete` | eliminazione di un job e del campione |
| `ops:manage` | creazione campagne, sensori e topologie; revoca sensori |
| `reports:manage` | generazione ed eliminazione report |
| `plugins:manage` | elenco, configurazione, abilita/disabilita, installazione plugin |
| `activation:manage` | cambio modalità di attivazione |
| `lab:control` | solo mutazioni admin sullo storico `/ops/lab-runs` (creazione/chiusura record legacy; il backend native Lab è rimosso) |
| `users:manage` | elenco e modifica utenti |
| `audit:read` | lettura audit |
| `sandbox:manage` | sandbox broker e chiave interna |

Compatibilità: la colonna `users.is_admin` resta. `role_of(user)` tratta un
utente con `is_admin` vero come `admin` e accetta anche `role="admin"`.
Valori sconosciuti o mancanti ricadono su `viewer` (fail closed).

## 2. Matrice endpoint

| Endpoint | viewer | analyst | admin |
|---|---|---|---|
| `GET /ops/summary`, `/ops/analysis-capabilities`, `/events/stats` | 200 | 200 | 200 |
| `GET /ops/campaigns`, `/ops/sensors`, `/ops/topologies`, `/ops/deception/vm`, `/activation` | 200 | 200 | 200 |
| `GET /events/`, `/events/{id}`, `/ops/analysis-jobs*`, `/ops/lab-runs`, `/ops/samples`, `/reports/`, `/reports/templates`, `/reports/{id}/html|pdf`, `/containers/active` | 403 | 200 | 200 |
| `GET /export/csv|json|pdf` | 403 | 200 | 200 |
| `POST /ops/analysis-jobs`, `DELETE /ops/analysis-jobs/{id}` | 403 | 403 | 201/200 |
| `POST /ops/campaigns`, `/ops/sensors`, `/ops/topologies`, `/ops/sensors/{id}/revoke`, `/ops/lab-runs`, `/ops/lab-runs/{id}/finish` | 403 | 403 | 201/200 |
| `POST /reports/generate`, `DELETE /reports/{id}` | 403 | 403 | 200 |
| `POST /activation`, `/ops/deception/vm`, `/ops/deception/vm/{id}/reset`, `DELETE /ops/deception/vm/{id}` | 403 | 403 | 200/4xx |
| `GET /ops/deception/vm/{id}/serial` | 403 | 403 | 200 |
| `/lab/*` (ritirate: templates, status, events, evidence, history, validate, start, stop) | 404 | 404 | 404 |
| `/plugins/*` | 403 | 403 | 200 |
| `/containers/create|exec`, `DELETE /containers/{id}` | 403 | 403 | 200 (o chiave interna) |
| `GET/PATCH /auth/users[/{username}]`, `GET /ops/audit` | 403 | 403 | 200 |
| `POST /events/ingest`, `/sensors/{id}/config|heartbeat` | chiave interna/sensore (invariato) | | |

Il pannello UI non è ancora aggiornato per nascondere le azioni negate: la
UI mostra il 403 dell'API. È un punto K5.

## 3. Promozione e cambio ruolo

- Gli utenti creati da `POST /auth/register` sono `viewer`; il payload rifiuta
  campi extra (`is_admin`, `role`).
- `POST /auth/setup` crea il primo admin con `role="admin"`,
  `is_admin=True`, audit `auth.setup_admin`.
- `PATCH /auth/users/{username}` accetta solo `role` e `is_active`.
  Aggiorna `role` e `is_admin` insieme, incrementa `token_version` (i token
  access/refresh emessi prima diventano 401) e scrive `user.update`
  nell'audit con ruolo attivo vecchio/nuovo.
- L'ultimo admin attivo non può essere declassato o disattivato: `409`.
- Migrazione `0008`: utenti esistenti con `is_admin` vero → `admin`, altri →
  `analyst`. I nuovi account via API partono `viewer`.

## 4. SSO Aegis → Kraken

Flusso: `POST /auth/sso` con assertion firmata HS256 (secret ≥ 32 byte),
`iss`, `aud`, `exp`, `iat`, `jti`, `sub`, `username`, `role`.

- Verifica `iss`/`aud`/firma/scadenza (`decode_sso_assertion`).
- `jti` monouso consumato su Redis (`consume_sso_jti`); la replica è 401.
- Utente locale nel namespace `aegis:<username>`; non può sovrapporsi a un
  account Kraken nativo. Nessuna password impostata dall'utente: la password
  hashata è casuale.
- **Default (`KRAKEN_SSO_TRUST_ADMIN_CLAIM=false`)**: un nuovo utente SSO è
  `viewer`. Il claim `admin` del Brain non promuove. Il ruolo locale è
  autoritativo: solo un admin Kraken lo cambia, con audit.
- **Opzione suite (`KRAKEN_SSO_TRUST_ADMIN_CLAIM=true`)**: il claim sincronizza
  il ruolo (`admin` → `admin`, `viewer` → `viewer`, altro → `analyst`) e ogni
  cambio scrive `user.role.sso_sync` e incrementa `token_version`. Da usare
  solo se la suite deve seguire il claim del Brain.
- Account disattivato: 403. Audit `auth.sso.provision` / `auth.sso`.

## 5. Audit

Tabella `audit_logs` (append-only a livello applicativo, nessun endpoint di
modifica/cancellazione). Campi: `occurred_at`, `actor`, `actor_role`, `action`,
`target_type`, `target_id`, `outcome`, `detail`.

- Scritto nella stessa transazione della mutazione (rollback = niente audit
  fantasma); le azioni invalide (403/404/422) non producono righe.
- `detail` viene redatto: chiavi con `password`, `passwd`, `token`, `secret`,
  `api_key`, `authorization`, `cookie`, `sensor_key`, `private_key`, `ntlm`
  diventano `[redacted]`; stringhe max 512 caratteri; liste/dict max 50
  elementi; profondità max 4.
- Mai salvati: chiave sensore grezza, hash chiave, comando eseguito nella
  sandbox, valori di configurazione dei plugin (solo i nomi delle chiavi).
- Endpoint di lettura: `GET /ops/audit` (admin), filtri `action`, `actor`,
  `outcome`, paginazione `offset`/`limit` con header `X-Total-Count`/`X-Page*`.

Azioni registrate (K1): `auth.login`, `auth.change_password`,
`auth.setup_admin`, `auth.sso`, `auth.sso.provision`, `user.register`,
`user.update`, `user.role.sso_sync`, `analysis_job.create`,
`analysis_job.delete`, `report.generate`, `report.delete`, `campaign.create`,
`sensor.create`, `sensor.revoke`, `topology.create`, `lab_run.create`,
`lab_run.finish` (storico legacy), `activation.set`, `deception.vm.start`,
`deception.vm.reset`, `deception.vm.stop`,
`plugin.enable`, `plugin.disable`, `plugin.config`, `plugin.install`,
`plugin.uninstall`, `container.create`, `container.exec`, `container.destroy`.
`lab.start`/`lab.stop` restano solo in righe audit storiche: le route che le
producevano sono state rimosse il 2026-12-30.

## 6. Evidenza e limiti

Evidenza locale (2026-12-25, SQLite temporaneo, Redis finto):

- `tests/unit/test_rbac.py` (14 test): matrice pura, 200/403 per ruolo,
  nessuna lettura indiretta per viewer, validazione lab analyst, audit e
  redazione, utenti, lockout ultimo admin, revoca token, disattivazione,
  attivazione auditata, migrazione 0008 upgrade/backfill/downgrade/re-upgrade.
- `tests/integration/test_sso.py` (6 test): nuovo utente SSO viewer, ruolo
  locale autoritativo, trust flag con sync e revoca, jti monouso, aud errato,
  account disattivato.
- Suite: unit 206 passed / 2 skipped; integration 55 passed.

Limiti dichiarati:

- Non è eseguita una prova con PostgreSQL/Redis reali in questa fase.
- Nessun test browser (Chrome non presente): la UI non è verificata.
- L'audit non ha ancora retention o protezione tamper (hash chain/firma):
  previsto con la retention K2 e da rivalutare in security review K8.
- `GET /ops/audit` non applica limiti di frequenza dedicati.
- Il token JWT revocato per cambio ruolo vale come 401 finché Redis contiene
  il `jti`; `token_version` in DB rende invalido il token anche dopo la
  scadenza della voce Redis.
