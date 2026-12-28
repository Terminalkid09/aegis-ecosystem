# Aegis Brain

Aegis Brain is the control plane and **modular monolith** of the Aegis ecosystem:
a FastAPI application backed by PostgreSQL and Redis. It owns identity, ingest,
normalisation, deterministic detection, alerts, incidents, commands, network
policy, file analysis and the read-only view of Kraken. It does not execute
uploaded samples and never receives the Docker socket.

The separate Go agent (`aegis-agent`), the React console (`frontend`) and the
optional deception service (`services/kraken`) live in their own directories.

## Trust boundaries

- **Agents → Brain:** HTTPS with the per-agent identity; telemetry, command
  results and policy acknowledgements.
- **Kraken → Brain:** the only cross-service data path is the HMAC-signed HTTP
  outbox (`POST /api/v1/ingest/kraken`). Brain does not read Kraken's database.
- **Brain → Kraken:** delegated, one-minute, single-use SSO assertion for the
  read-only Kraken console wrapper; no shared database or admin credential.
- **Policy providers:** device rules are delivered through the authenticated
  Redis command queue; direct providers (nftables, pfSense, AWS security
  groups, dnsmasq sinkhole) are explicitly configured adapters. See
  [diagram 06](../docs/diagrams/06-firewall-dns-policy.svg).
- **AI Chat:** context is read read-only from Brain data, including Kraken
  events already ingested into Brain; cloud providers require explicit opt-in.
  See [docs/AI.md](../docs/AI.md).

## Runtime state

| Store | Used for |
|---|---|
| PostgreSQL | users and sessions metadata, agents, events, alerts, incidents, rules, commands, policy rules and transitions, AI threads/messages, audit log |
| Redis | command queue and delivery state, cache, rate limits, token blacklist, deduplication |
| Filesystem / PKI volume | local CA, enrollment material and backup artifacts; no secrets are baked into the image |

The API entrypoint is `app/main.py`. Database migrations are in `alembic/`.
Key settings live in `.env.example` (never commit a real `.env`); secrets can
also come from `*_FILE`, `AEGIS_SECRETS_DIR` or Vault KV v2, as described in
[docs/SECRETS.md](../docs/SECRETS.md).

## Directory layout

| Path | Contents |
|---|---|
| `app/main.py` | FastAPI application, CORS/CSRF middleware, lifespan and routers |
| `app/api/v1/` | Versioned API routes: auth, ingest, telemetry, alerts/incidents, AI, deception, policy, total, users and others |
| `app/core/` | Settings, security, dependencies/RBAC, rate guards, logging and secrets loading |
| `app/database/` | SQLAlchemy models and connection/session setup |
| `app/ingest/` | Normalisers for agents, syslog, Zeek, Suricata, firewall and file events |
| `app/services/` | Detection, correlation, SIEM store, command queue, AI providers/context, policy providers, retention and integrations |
| `app/rules/` | Static and Sigma rule definitions and loading |
| `alembic/versions/` | Reversible schema migrations |
| `tests/` | Unit and integration tests; integration fixtures need a disposable PostgreSQL and Redis |

## API surface (overview)

All routes are under `/api/v1`. The main groups are:

- `auth`, `users`, `audit` — login/session, first-run setup, OIDC, roles and audit;
- `ingest`, `enroll`, `telemetry`, `syslog`, `fim`, `ocsf` — agent and log ingestion;
- `detections`, `alerts` (under telemetry/incidents routes), `incidents`, `playbooks` — detection and response;
- `ai` — provider settings, threads and chat with read-only context;
- `deception` — Kraken overview and SSO token exchange;
- `policy`, `flows` — network policy, approvals, rollbacks, provider dry-run and flow records;
- `total`, `yara`, `discovery` — static file analysis and findings;
- `integrations`, `vault`, `telegram`, `demo` — operator integrations.

The router list is authoritative in `app/api/v1/router.py`.

## Run and test

The supported deployment path is Docker Compose from the repository root:

```bash
python scripts/setup.py
```

The Compose service is `aegis-brain`. For a focused test run, use a disposable
PostgreSQL/Redis or the repository integration harness; never point tests at a
live database. On a host shell where `.env` references container-only secret
files, unset `AEGIS_ENROLL_TOKEN_FILE` before starting pytest:

```bash
cd aegis-brain
env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest tests -q
```

Live API smoke and benchmark scripts are in `../scripts/` (`api_smoke.py`,
`pilot_soak.py`, `soak_7d.py`).

## Documentation

- [Architecture reference](../docs/ARCHITECTURE.md) and [diagrams](../docs/diagrams/README.md)
- [Operations](../docs/OPERATIONS.md), [secrets](../docs/SECRETS.md), [OIDC](../docs/OIDC.md), [threat model](../docs/THREAT_MODEL.md)
- [AI Chat](../docs/AI.md), [network policy evidence](../docs/benchmarks/5.0/network-policy.md)
- [Server packages and `aegisctl`](../docs/PACKAGING.md), [CLI reference](../docs/AEGISCTL_CLI.md)
- [Event schema v2](../docs/EVENT_SCHEMA_V2.md), [HA boundary](../docs/HA.md), [demo screenshots](../docs/assets/demo/README.md)

## License

Aegis Brain is part of the Aegis ecosystem, licensed under **AGPL-3.0-only**.
See the root [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Kraken is separately
licensed under MIT; see [services/kraken/LICENSE](../services/kraken/LICENSE).
