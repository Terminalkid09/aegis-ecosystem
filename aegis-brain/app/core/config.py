from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator, model_validator
from typing import Optional
import base64
import json

from app.core.secrets import apply_secret_sources

# File/Vault sources must populate os.environ before pydantic-settings reads
# it. This is deliberately before Settings() and never logs a value.
apply_secret_sources()

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # App Config
    APP_NAME: str = "Aegis-Brain"
    DEBUG: bool = False
    # Flag `Secure` sui cookie di sessione. Prima derivava da DEBUG
    # (`secure=not DEBUG`), il che legava la sicurezza di un cookie alla
    # verbosita' dei log: accendere il debug per una diagnosi toglieva il flag
    # a un cookie di sessione in produzione. Se il deploy e' in HTTP (lab o
    # pilot dietro un reverse proxy senza TLS) va messo a false ESPLICITAMENTE,
    # sapendo cosa si sta facendo.
    COOKIE_SECURE: bool = True
    ALLOWED_ORIGINS: str = "https://aegis.local,http://localhost:3000"

    # Database & Redis
    DATABASE_URL: str = "postgresql+asyncpg://postgres@localhost:5432/aegis"
    DB_BOOTSTRAP_CREATE_ALL: bool = False
    # Pool per processo/worker. Con più worker uvicorn il default 30+50 va
    # ridotto per non superare max_connections di PostgreSQL (es. 8 worker ×
    # (10+10) = 160 con max_connections=300).
    DB_POOL_SIZE: int = 30
    DB_MAX_OVERFLOW: int = 50
    DB_POOL_TIMEOUT: float = 60.0
    DB_POOL_RECYCLE: int = 300
    
    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def ensure_asyncpg_driver(cls, v: str) -> str:
        if v.startswith("postgresql://"):
            return v.replace("postgresql://", "postgresql+asyncpg://", 1)
        return v

    REDIS_URL: str = "redis://localhost:6379"
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: Optional[str] = None

    # JWT Security
    JWT_SECRET: Optional[str] = None
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60

    # Encryption (Envelope)
    MASTER_KEY_B64: Optional[str] = None

    # OSINT Providers
    SHODAN_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    VIRUSTOTAL_API_KEY: Optional[str] = None
    # Extended OSINT (optional, local-first): keyed adapters stay disabled
    # until a key is configured; local feeds remove the external dependency.
    URLSCAN_API_KEY: Optional[str] = None
    OTX_API_KEY: Optional[str] = None
    OSINT_LOCAL_FEED_DIR: str = ""
    OSINT_SPAMHAUS_DNSBL_ENABLED: bool = False
    OSINT_NVD_ONLINE_ENABLED: bool = False
    OSINT_CACHE_TTL: int = 86400  # 24 hours

    # AI Config
    # Versione della piattaforma: una sola fonte per OpenAPI, endpoint root e
    # dashboard (prima era scritta a mano in due punti e la UI mostrava una
    # versione diversa da quella vera). Si alza qui, in un posto solo.
    APP_VERSION: str = "5.0.0"
    OLLAMA_URL: Optional[str] = None
    OLLAMA_DEFAULT_MODEL: str = "aegis-default"
    # Audit: allowlist modelli caricabili via API (niente pull arbitrari).
    # Vuoto = solo default + tinyllama (uso interno report).
    OLLAMA_ALLOWED_MODELS: str = ""
    # --- Provider AI pluggabile ---------------------------------------
    # auto      = ollama se configurato, altrimenti gemini/openai se la
    #             chiave esiste, altrimenti disabled (nessuna chiamata)
    # disabled  = AI spenta per scelta: gli endpoint rispondono con stato
    #             esplicito, mai testo finto
    # ollama    = modello locale (o server potente in rete via OLLAMA_URL)
    # gemini    = Google AI Studio (free tier), chiave dalla dashboard
    # openai    = qualunque endpoint OpenAI-compatibile (OPENAI_BASE_URL)
    AI_PROVIDER: str = "auto"
    # Vuoto = default del provider (OLLAMA_DEFAULT_MODEL / GEMINI_MODEL / ...)
    AI_MODEL: str = ""
    # Consenso all'arricchimento automatico degli alert con provider CLOUD.
    # false = con Gemini/OpenAI il contenuto (anonimizzato) esce SOLO su
    # richiesta dell'operatore; i provider locali (ollama) sono sempre
    # automatici perche' nulla lascia la rete. Prima era true, che con una
    # chiave cloud configurata significava esfiltrazione senza opt-in:
    # impostabile anche dalla dashboard (app_settings.ai.automatic_enrich).
    AI_AUTOMATIC_ENRICH: bool = False
    # Maximum characters of read-only Aegis/Kraken context placed in a chat prompt.
    AI_CONTEXT_MAX_CHARS: int = 12000
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    OPENAI_API_KEY: str = ""
    OPENAI_BASE_URL: str = "https://api.openai.com/v1"
    OPENAI_MODEL: str = "gpt-4o-mini"
    AI_RATE_LIMIT_PER_MIN: int = 20
    # Enterprise default: NO silent stub. In DEBUG lab it may fallback for DX,
    # in prod it must return an explicit degraded error instead of fake AI text.
    AI_DEV_FALLBACK: bool = False

    # Security Keys
    AEGIS_API_KEY: Optional[str] = None
    AGENT_ENROLL_KEY: Optional[str] = None
    # Audit: registrazione aperta (lab) vs solo-admin (enterprise).
    # False = POST /auth/register richiede JWT admin (niente self-service).
    ALLOW_OPEN_REGISTRATION: bool = True

    # ── OIDC umano (WP-PLAT-01) ────────────────────────────────────────────
    # Provider-neutral: Entra ID, Okta, Keycloak, Authentik. Local login remains
    # available by default as the documented break-glass path.
    OIDC_ENABLED: bool = False
    OIDC_ISSUER: str = ""
    OIDC_DISCOVERY_URL: str = ""
    OIDC_CLIENT_ID: str = ""
    OIDC_CLIENT_SECRET: str = ""
    # Empty = PUBLIC_BASE_URL + /api/v1/auth/oidc/callback.
    OIDC_REDIRECT_URI: str = ""
    OIDC_SCOPES: str = "openid email profile"
    OIDC_BUTTON_LABEL: str = "Sign in with SSO"
    OIDC_GROUPS_CLAIM: str = "groups"
    # JSON object, e.g. {"aegis-admins":"admin","aegis-analysts":"analyst"}.
    OIDC_GROUP_ROLE_MAP: str = "{}"
    OIDC_DEFAULT_ROLE: str = "viewer"
    OIDC_AUTO_CREATE_USERS: bool = True
    OIDC_LINK_BY_EMAIL: bool = True
    OIDC_SYNC_ROLE: bool = True
    OIDC_REQUIRE_VERIFIED_EMAIL: bool = True
    OIDC_ALLOW_LOCAL_LOGIN: bool = True
    OIDC_HTTP_TIMEOUT_S: int = 10
    OIDC_CLOCK_SKEW_S: int = 60

    # Automazione SOAR idempotente (audit L1): un playbook esegue le sue azioni
    # una sola volta per (playbook, alert) entro questa finestra. Evita che un
    # alert non risolto ri-attivi contenimento (kill/isolate) ogni minuto.
    PLAYBOOK_IDEMPOTENCY_TTL_S: int = 86400
    # Coda comandi per agente: oltre il cap il comando viene RIFIUTATO, non
    # silenziosamente scartato dal LTRIM. 100 comandi coprono un burst di
    # contenimento mentre l'agente e' momentaneamente offline.
    COMMAND_QUEUE_MAX: int = 100
    # At-least-once delivery: un comando non ackato torna in coda dopo questo
    # lease; oltre COMMAND_MAX_DELIVERIES finisce in DLQ invece di loopare.
    COMMAND_VISIBILITY_TIMEOUT_S: int = 60
    COMMAND_MAX_DELIVERIES: int = 5

    # Rate limiting (audit S1). Lo storage in memoria vale solo per il singolo
    # processo uvicorn: in pilot/HA va puntato a Redis (es. redis://...).
    RATE_LIMIT_STORAGE_URI: Optional[str] = None
    # Dietro reverse proxy (Caddy) request.client.host è SEMPRE l'IP del proxy:
    # senza questo flag tutti i limiti per-IP collassano in un bucket unico
    # condiviso da tutti gli utenti. Attivare solo se l'ingress è il nostro proxy.
    RATE_LIMIT_TRUST_FORWARDED_FOR: bool = False
    # Limite anti brute-force sull'enroll (per IP). Default invariato
    # 10/minuto; alzalo solo in stack di test o roll-out fidati.
    ENROLL_RATE_LIMIT: str = "10/minute"

    # Detection canary (M4 Fase 5): rule_id separati da virgola in log-only.
    RULE_CANARY_IDS: str = ""

    # Correlation windows (M5 Fase 6): finestre configurabili, mai hardcodate.
    CORR_BRUTEFORCE_THRESHOLD: int = 5
    CORR_BRUTEFORCE_WINDOW_S: int = 60
    CORR_LINEAGE_COOLDOWN_S: int = 1800
    CORR_LINEAGE_PARENT_TTL_S: int = 300
    CORR_BEACON_MIN_SAMPLES: int = 5
    CORR_BEACON_WINDOW_S: int = 3600
    CORR_BEACON_MAX_VARIANCE: float = 5.0
    CORR_AUTOGROUP_WINDOW_MIN: int = 30

    # Demo / lab endpoints (MUST stay False in prod — SentinelOne-style hardening)
    ALLOW_DEMO: bool = False

    # Modern deploy (one-liner + job queue, Falcon-style)
    DEPLOY_TOKEN_TTL_MINUTES: int = 15
    ARTIFACT_DIR: str = "/app/artifacts"
    PUBLIC_BASE_URL: str = "https://aegis.local"

    # Device PKI (M6 Fase 7): CA + revoche + chiave manifest, fuori dal repo.
    PKI_DIR: str = "/app/pki"
    PKI_CA_TTL_DAYS: int = 3650
    PKI_DEVICE_TTL_DAYS: int = 825
    # Mutual auth agent (post-audit): off | optional | required.
    MTLS_MODE: str = "off"
    # 4.2.9: the legacy full-certificate header is not proof of possession.
    # Reject it at the HTTP boundary; proxy-injected fingerprint headers remain
    # the supported path. Can be disabled only for a documented migration.
    MTLS_REJECT_LEGACY_HEADER: bool = True
    # Profilo di deployment esplicito: lab (compat), pilot (mTLS optional),
    # prod (mTLS required + strict). Evita di dedurre la postura da flag
    # sparsi e rende riconoscibile un deploy "prod" ancora senza mTLS.
    AEGIS_PROFILE: str = "lab"
    # Guard production (gap-closing P2.7): con true il brain RIFIUTA di partire
    # se MTLS_MODE != required. Default false (dev/lab liberi).
    ENTERPRISE_STRICT: bool = False

    # Aegis Total (analisi statica: nessun decompilatore, solo struttura/stringhe/IOC)
    TOTAL_MAX_FILE_MB: int = 100
    TOTAL_MAX_ZIP_MB: int = 200
    TOTAL_MAX_FILES_PER_ZIP: int = 2000
    TOTAL_RETENTION_DAYS: int = 7

    # ── YARA feed firmati (aggiornamento firme) ─────────────────────────────
    # Disabilitato di default: un feed esterno è una supply chain. Quando è
    # abilitato, il Brain richiede una chiave Ed25519 e verifica la firma sul
    # corpo grezzo PRIMA di interpretare il JSON. Nessun import unsigned.
    YARA_FEED_ENABLED: bool = False
    YARA_FEED_URLS: str = ""
    YARA_FEED_PUBLIC_KEY_B64: str = ""
    YARA_FEED_KEY_ID: str = ""
    YARA_FEED_INTERVAL_S: int = 3600
    YARA_FEED_TIMEOUT_S: int = 20
    YARA_FEED_MAX_BYTES: int = 8 * 1024 * 1024
    # Solo per test/localhost espliciti; in produzione HTTPS obbligatorio.
    YARA_FEED_ALLOW_HTTP: bool = False

    # Data retention in giorni (configurabile — decisioni M0 Fase 1).
    # Enforcement (purge job) in Fase 8/9; qui solo perimetro configurabile.
    RETENTION_TELEMETRY_DAYS: int = 14
    RETENTION_ALERTS_DAYS: int = 90
    RETENTION_AUDIT_DAYS: int = 365
    RETENTION_SYSLOG_DAYS: int = 30
    RETENTION_FLOWS_DAYS: int = 30
    # Audit F-05: retention attiva di default (con guardie: backup verificato
    # e audit mai auto-purgati in run_retention_purge). Disattivare solo in lab.
    RETENTION_ENABLED: bool = True

    # Dedup event_id (Fase 4): TTL in Redis, fallback in memoria 20k.
    DEDUP_TTL_SECONDS: int = 86400
    DEDUP_CAPACITY: int = 20000

    # Anti flood (Fase 1): ceiling eventi/min per agente. Default 10000 —
    # ordini di grandezza sopra il tasso reale di un sensore, sotto una tempesta.
    APP_EVENTS_PER_MIN: int = 10000

    # Profilo lab (opt-in): processi considerati normali su questa macchina.
    # Vuoto per default: in produzione il comportamento e' identico e nessuna
    # regola viene disabilitata. Popolato solo dove il tooling di sviluppo
    # (shell, grep, WSL, compressione memoria) genererebbe alert a raffica.
    LAB_PROCESS_ALLOWLIST: str = ""

    # WS-NF NetFlow/IPFIX collector (opt-in): spento di default. Quando
    # attivo ascolta UDP su NETFLOW_PORT e accetta export solo dagli IP
    # in NETFLOW_ALLOW_SOURCES (CSV) — NetFlow è UDP non firmato, la ACL
    # è il confine di autenticazione (R0 §8).
    NETFLOW_COLLECTOR_ENABLED: bool = False
    NETFLOW_PORT: int = 2055
    # 127.0.0.1 = solo locale (default sicuro). Dentro il container va 0.0.0.0
    # solo perche' la porta pubblicata e' gia' legata a 127.0.0.1 sull'host.
    NETFLOW_BIND: str = "127.0.0.1"
    NETFLOW_ALLOW_SOURCES: str = ""

    # ── WS-N network policy (firewall + DNS sinkhole) ───────────────────────
    # Control-plane and shared-infrastructure refusal lists (C8, invariant 4/5).
    POLICY_PROTECTED_CIDRS: str = "127.0.0.0/8,::1/128"
    POLICY_SHARED_INFRA_CIDRS: str = (
        "8.8.8.0/24,8.8.4.0/24,1.1.1.0/24,1.0.0.0/24,9.9.9.0/24,"
        "208.67.222.0/24,151.101.0.0/16,104.16.0.0/13,"
        "2606:4700::/32,2001:4860:4860::/48"
    )
    # nftables provider (Brain host, N2).
    POLICY_NFT_BIN: str = "nft"
    POLICY_PFSENSE_URL: str = ""
    POLICY_PFSENSE_API_KEY: str = ""
    POLICY_PFSENSE_TIMEOUT_S: float = 5.0
    POLICY_PFSENSE_INTERFACE: str = "wan"
    POLICY_AWS_REGION: str = ""
    POLICY_AWS_ENDPOINT: str = ""
    POLICY_AWS_ACCESS_KEY_ID: str = ""
    POLICY_AWS_SECRET_ACCESS_KEY: str = ""
    POLICY_AWS_SESSION_TOKEN: str = ""
    POLICY_AWS_SG_ID: str = ""
    POLICY_AWS_TIMEOUT_S: float = 5.0
    # dnsmasq sinkhole provider (N4).
    POLICY_DNSMASQ_DIR: str = "/app/dnsmasq-policy"
    POLICY_DNSMASQ_BIN: str = "/usr/sbin/dnsmasq"
    POLICY_DNSMASQ_RELOAD_CMD: str = ""
    POLICY_DNSMASQ_SINKHOLE_IPV4: str = "0.0.0.0"  # nosec B104 - DNS answer, not a bind address
    POLICY_DNSMASQ_SINKHOLE_IPV6: str = "::"
    # aegis_agent delivery (N7/N8).
    POLICY_AGENT_DELIVERY_TIMEOUT_S: int = 30
    POLICY_EXPIRY_TASK_ENABLED: bool = True
    # Capture session uploads (N5).
    POLICY_CAPTURE_DIR: str = "/app/artifacts/captures"
    POLICY_CAPTURE_MAX_BYTES: int = 52428800
    # WS-H honeytokens (decoy files, access decisions, containment budget).
    HONEYTOKEN_AUTO_CONTAIN: bool = False
    HONEYTOKEN_CONTAIN_TTL_S: int = 600
    HONEYTOKEN_CONTAIN_BUDGET_PER_HOUR: int = 3
    HONEYTOKEN_LOGON_WINDOW_S: int = 300
    HONEYTOKEN_SCANNER_PROCESSES: str = "msmpeng.exe,searchindexer.exe,backup-agent,veeamagent.exe"
    # Organization domain used in realistic "defense" decoy content. When
    # empty, a safe internal default is derived from PUBLIC_BASE_URL or
    # corp.local; set the customer's real domain for production deployments.
    HONEYTOKEN_ORG_DOMAIN: str = ""
    # "defense" produces realistic files without visible canary markers;
    # "lab" keeps obvious markers and .invalid domains for training/demos.
    HONEYTOKEN_DEFAULT_MODE: str = "defense"

    # ── SIEM v4: ingestione multi-sorgente ──────────────────────────────────
    # `SIEM_ENABLED` spegne l'intero percorso di ingestione esterna (parser,
    # store, detection Sigma) lasciando intatta la pipeline degli agenti.
    SIEM_ENABLED: bool = True
    SIEM_RETENTION_DAYS: int = 30
    # Dedup eventi per `event_id` (hash sorgente+payload): un relay che
    # reinvia la stessa riga non crea un alert duplicato.
    SIEM_EVENT_DEDUP_TTL_S: int = 86400
    # Bound sull'ingestione: oltre, il payload viene troncato dichiarandolo.
    SIEM_MAX_EVENTS_PER_REQUEST: int = 5000
    SIEM_SEARCH_MAX_LIMIT: int = 500

    # Kraken deception ingest (Gate D). Off by default: enabling it requires
    # both a dedicated API key and the HMAC secret, so a missing secret can
    # never turn into an unauthenticated write path.
    KRAKEN_INGEST_ENABLED: bool = False
    # Dedicated key sent by Kraken as X-Api-Key (source=kraken,
    # scope=kraken:write). The global AEGIS_API_KEY remains accepted for
    # backward compatibility.
    KRAKEN_INGEST_KEY: Optional[str] = None
    KRAKEN_INGEST_SECRET: Optional[str] = None
    KRAKEN_INGEST_MAX_BYTES: int = 1_048_576
    KRAKEN_INGEST_MAX_EVENTS: int = 500
    # Delegated login for the separate Kraken UI. The Brain signs a very
    # short-lived assertion (aud=kraken) with a key that is NOT the Aegis JWT
    # key; Kraken exchanges it once for its own local session. Disabled unless
    # explicitly configured, so a deployment that has no Kraken keeps no
    # cross-service signing secret around.
    KRAKEN_SSO_ENABLED: bool = False
    KRAKEN_SSO_SECRET: Optional[str] = None
    KRAKEN_SSO_TTL_SECONDS: int = 60
    # Listener syslog (UDP+TCP). Default OFF: si abilita esplicitamente, così
    # nessuna porta in ascolto compare per caso in un deploy.
    SYSLOG_ENABLED: bool = False
    # Secure by default: in loopback. Per ricevere da rsyslog/firewall su altri
    # host va impostato esplicitamente a 0.0.0.0 (consapevolmente, dietro firewall).
    SYSLOG_BIND: str = "127.0.0.1"
    SYSLOG_PORT: int = 5514
    SYSLOG_TCP_ENABLED: bool = True
    # Per-source syslog budget (messages/minute). 0 disables the per-source cap;
    # the global MAX_QUEUE bound still applies.
    SYSLOG_RATE_LIMIT_PER_MIN: int = 600

    @field_validator(
        "RETENTION_TELEMETRY_DAYS",
        "RETENTION_ALERTS_DAYS",
        "RETENTION_AUDIT_DAYS",
        "RETENTION_SYSLOG_DAYS",
        "SIEM_RETENTION_DAYS",
        mode="before",
    )
    @classmethod
    def _positive_retention(cls, v) -> int:
        iv = int(v)
        if iv <= 0:
            raise ValueError("retention days must be positive")
        return iv

    @model_validator(mode="after")
    def validate_secrets(self):
        if not self.DEBUG:
            if not self.JWT_SECRET or len(self.JWT_SECRET) < 32:
                raise ValueError("JWT_SECRET must be at least 32 characters in production")
            if not self.AGENT_ENROLL_KEY or len(self.AGENT_ENROLL_KEY) < 16:
                raise ValueError("AGENT_ENROLL_KEY must be at least 16 characters in production")
            if not self.AEGIS_API_KEY or len(self.AEGIS_API_KEY) < 32:
                raise ValueError("AEGIS_API_KEY must be at least 32 characters in production")
            if not self.MASTER_KEY_B64:
                raise ValueError("MASTER_KEY_B64 is required in production")
            try:
                if len(base64.b64decode(self.MASTER_KEY_B64, validate=True)) != 32:
                    raise ValueError
            except Exception as exc:
                raise ValueError("MASTER_KEY_B64 must decode to exactly 32 bytes") from exc
            insecure_markers = ("change-me", "replace-with", "password", "for_v4.0.0")
            for name in ("JWT_SECRET", "AGENT_ENROLL_KEY", "AEGIS_API_KEY", "REDIS_PASSWORD", "KRAKEN_INGEST_KEY"):
                value = getattr(self, name, None)
                if value and any(marker in value.lower() for marker in insecure_markers):
                    raise ValueError(f"{name} contains an insecure placeholder")
            # Audit F-01: registrazione self-service vietata fuori dal lab.
            if self.ALLOW_OPEN_REGISTRATION:
                raise ValueError("ALLOW_OPEN_REGISTRATION must be false in production")
        # Audit F-01: vale anche col flag enterprise esplicito in lab.
        if self.ENTERPRISE_STRICT and self.ALLOW_OPEN_REGISTRATION:
            raise ValueError("ALLOW_OPEN_REGISTRATION must be false when ENTERPRISE_STRICT is true")
        if self.KRAKEN_INGEST_ENABLED:
            secret = (self.KRAKEN_INGEST_SECRET or "").strip()
            if len(secret) < 32:
                raise ValueError(
                    "KRAKEN_INGEST_SECRET must be at least 32 characters when "
                    "KRAKEN_INGEST_ENABLED is true"
                )
            ingest_key = (self.KRAKEN_INGEST_KEY or "").strip()
            if ingest_key and len(ingest_key) < 32:
                raise ValueError(
                    "KRAKEN_INGEST_KEY must be at least 32 characters when set"
                )
        if self.KRAKEN_SSO_ENABLED:
            sso_secret = (self.KRAKEN_SSO_SECRET or "").strip()
            if len(sso_secret) < 32:
                raise ValueError(
                    "KRAKEN_SSO_SECRET must be at least 32 characters when "
                    "KRAKEN_SSO_ENABLED is true"
                )
            if sso_secret == (self.JWT_SECRET or ""):
                raise ValueError("KRAKEN_SSO_SECRET must be distinct from JWT_SECRET")
        # Audit F-03: profili enterprise senza mTLS required non partono.
        if self.ENTERPRISE_STRICT and (self.MTLS_MODE or "").lower() != "required":
            raise ValueError("ENTERPRISE_STRICT requires MTLS_MODE=required")
        profile = (self.AEGIS_PROFILE or "lab").strip().lower()
        if profile not in ("lab", "pilot", "prod"):
            raise ValueError("AEGIS_PROFILE must be one of: lab, pilot, prod")
        if profile == "prod":
            if (self.MTLS_MODE or "").lower() != "required":
                raise ValueError("AEGIS_PROFILE=prod requires MTLS_MODE=required")
            if not self.ENTERPRISE_STRICT:
                raise ValueError("AEGIS_PROFILE=prod requires ENTERPRISE_STRICT=true")
            if not (self.RATE_LIMIT_STORAGE_URI or "").strip():
                raise ValueError(
                    "AEGIS_PROFILE=prod requires RATE_LIMIT_STORAGE_URI (shared Redis)"
                )
        if self.YARA_FEED_ENABLED:
            urls = [u.strip() for u in (self.YARA_FEED_URLS or "").split(",") if u.strip()]
            if not urls:
                raise ValueError("YARA_FEED_ENABLED=true requires YARA_FEED_URLS")
            if not (self.YARA_FEED_PUBLIC_KEY_B64 or "").strip():
                raise ValueError("YARA_FEED_ENABLED=true requires YARA_FEED_PUBLIC_KEY_B64")
            try:
                if len(base64.b64decode(self.YARA_FEED_PUBLIC_KEY_B64, validate=True)) != 32:
                    raise ValueError
            except Exception as exc:
                raise ValueError("YARA_FEED_PUBLIC_KEY_B64 must decode to exactly 32 bytes") from exc
            if self.YARA_FEED_INTERVAL_S < 60:
                raise ValueError("YARA_FEED_INTERVAL_S must be at least 60 seconds")
            if self.YARA_FEED_TIMEOUT_S <= 0:
                raise ValueError("YARA_FEED_TIMEOUT_S must be positive")
            if not 1024 <= self.YARA_FEED_MAX_BYTES <= 64 * 1024 * 1024:
                raise ValueError("YARA_FEED_MAX_BYTES must be between 1 KB and 64 MB")
        if self.OIDC_ENABLED:
            if not (self.OIDC_ISSUER or "").strip():
                raise ValueError("OIDC_ENABLED=true requires OIDC_ISSUER")
            if not (self.OIDC_CLIENT_ID or "").strip():
                raise ValueError("OIDC_ENABLED=true requires OIDC_CLIENT_ID")
            if "openid" not in (self.OIDC_SCOPES or "").split():
                raise ValueError("OIDC_SCOPES must include openid")
            if self.OIDC_HTTP_TIMEOUT_S <= 0:
                raise ValueError("OIDC_HTTP_TIMEOUT_S must be positive")
            if self.OIDC_CLOCK_SKEW_S < 0:
                raise ValueError("OIDC_CLOCK_SKEW_S must not be negative")
            allowed_roles = {"viewer", "user", "auditor", "responder", "analyst", "admin"}
            if (self.OIDC_DEFAULT_ROLE or "").lower() not in allowed_roles:
                raise ValueError("OIDC_DEFAULT_ROLE is not a known role")
            try:
                role_map = json.loads(self.OIDC_GROUP_ROLE_MAP or "{}")
            except json.JSONDecodeError as exc:
                raise ValueError("OIDC_GROUP_ROLE_MAP must be valid JSON") from exc
            if not isinstance(role_map, dict):
                raise ValueError("OIDC_GROUP_ROLE_MAP must be a JSON object")
            if any(str(role).lower() not in allowed_roles for role in role_map.values()):
                raise ValueError("OIDC_GROUP_ROLE_MAP contains an unknown role")
        return self

settings = Settings()
