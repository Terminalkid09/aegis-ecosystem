from __future__ import annotations
import secrets
import sys
from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings
from loguru import logger


class Settings(BaseSettings):
    # App
    APP_NAME: str = "Kraken"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = False
    SECRET_KEY: str = ""
    INTERNAL_API_KEY: str = ""
    ALLOW_REGISTRATION: bool = False
    # Mounted behind Caddy at /kraken in the Aegis stack; empty = standalone.
    PUBLIC_BASE_PATH: str = ""
    # Container name shown in the first-run setup hint for this deployment.
    SETUP_CONTAINER_NAME: str = "kraken_app"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://kraken:kraken_pass@localhost:5432/krakendb"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_PASSWORD: Optional[str] = None

    # JWT
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_EXPIRE_MINUTES: int = 15
    JWT_REFRESH_EXPIRE_MINUTES: int = 60 * 24 * 7
    JWT_ISSUER: str = "kraken"
    # Delegated login from the Aegis Brain. The assertion is signed with a
    # dedicated secret (never the Brain JWT key) and exchanged exactly once.
    KRAKEN_SSO_ENABLED: bool = False
    KRAKEN_SSO_SECRET: str = ""
    KRAKEN_SSO_ISSUER: str = "aegis-brain"
    KRAKEN_SSO_AUDIENCE: str = "kraken"
    # K1: by default the Brain `admin` claim never promotes a Kraken account.
    # An admin promotes a user explicitly from Kraken and the change is audited.
    # Set true only in a suite deployment that must follow the Brain claim.
    KRAKEN_SSO_TRUST_ADMIN_CLAIM: bool = False

    # Docker sandbox
    SANDBOX_IMAGE: str = "kraken_sandbox"
    SANDBOX_MAX_LIFETIME: int = 300
    # Legacy: accepted for existing .env files; sandboxes now use network_mode=none.
    SANDBOX_NETWORK: str = "kraken_sandbox_net"
    SANDBOX_MAX_CONCURRENT: int = 20
    SANDBOX_BROKER_URL: str = "http://kraken_sandbox_broker:8100"
    SANDBOX_BROKER_TOKEN: str = ""
    # Internal lifecycle controller for optional sensors/RDP/broker containers.
    KRAKEN_ACTIVATION_URL: str = "http://aegis-kraken-control:8200"
    KRAKEN_ACTIVATION_TIMEOUT_S: float = 25.0
    MALWARE_MAX_FILE_BYTES: int = 64 * 1024 * 1024
    MALWARE_MAX_SESSION_BYTES: int = 256 * 1024 * 1024
    MALWARE_RETENTION_DAYS: int = 30
    MALWARE_MAX_TOTAL_BYTES: int = 5 * 1024 * 1024 * 1024
    # Scheduled retention job (events in DB + captured samples on disk).
    RETENTION_ENABLED: bool = True
    RETENTION_INTERVAL_S: int = 3600
    EVENT_RETENTION_DAYS: int = 90
    # K2: file-analysis jobs and objects (local/S3), partial uploads and reports.
    FILE_ANALYSIS_RETENTION_DAYS: int = 90
    FILE_ANALYSIS_MAX_TOTAL_BYTES: int = 5 * 1024 * 1024 * 1024
    FILE_ANALYSIS_UPLOAD_STALE_HOURS: int = 24
    REPORT_RETENTION_DAYS: int = 90
    # Audit trail age retention; tamper-evident external export/WORM remains
    # an operator responsibility because the DB owner can rewrite rows.
    AUDIT_RETENTION_DAYS: int = 365
    # Backup observability (K6): status file written by scripts/backup.sh.
    # The API container needs read access to the file (for example a read-only
    # mount of the backup volume); a missing file is reported as never_run.
    BACKUP_STATUS_FILE: str = "/backups/kraken_backup_status.json"
    BACKUP_RPO_SECONDS: int = 86400

    # Paths — configurabili
    DATA_DIR: str = "/app/data"
    MALWARE_DIR: str = "/app/data/malware"
    LOGS_DIR: str = "/app/data/logs"
    SIEM_LOG_FILE: str = "/app/data/logs/siem.jsonl"
    GEOIP_DB_PATH: str = "/app/data/GeoLite2-City.mmdb"

    # Aegis control plane (Kraken → Brain)
    AEGIS_INGEST_ENABLED: bool = False
    AEGIS_INGEST_URL: str = ""
    AEGIS_INGEST_KEY: str = ""
    AEGIS_INGEST_SECRET: str = ""
    AEGIS_INGEST_TIMEOUT_S: float = 5.0
    # Opt-in additive field raw.analysis_summary (schema kraken.analysis_summary.v1).
    # Default false keeps the existing outbox payload contract unchanged.
    AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED: bool = False
    # Optional deep-static engine: Kraken uploads the sample to the Brain's
    # internal Total engine with the shared service key (never executes it).
    AEGIS_TOTAL_URL: str = ""
    AEGIS_TOTAL_KEY: str = ""
    AEGIS_TOTAL_TIMEOUT_S: float = 180.0
    # Transactional outbox worker. The defaults drain quickly without hammering
    # Aegis; max attempts prevents a poison event from looping forever.
    AEGIS_OUTBOX_POLL_INTERVAL_S: float = 2.0
    AEGIS_OUTBOX_BATCH_SIZE: int = 500
    AEGIS_OUTBOX_MAX_ATTEMPTS: int = 8
    AEGIS_OUTBOX_BACKOFF_BASE_S: float = 2.0
    AEGIS_OUTBOX_BACKOFF_MAX_S: float = 300.0
    AEGIS_OUTBOX_STALE_AFTER_S: int = 300

    # Telegram
    TELEGRAM_BOT_TOKEN: Optional[str] = None
    TELEGRAM_CHAT_ID: Optional[str] = None

    # Sensors
    SSH_SENSOR_PORT: int = 2222
    HTTP_SENSOR_PORT: int = 8080
    FTP_SENSOR_PORT: int = 2121
    TELNET_SENSOR_PORT: int = 2323
    SMB_SENSOR_PORT: int = 445
    RDP_SENSOR_PORT: int = 3389
    SMTP_SENSOR_PORT: int = 2525
    MYSQL_SENSOR_PORT: int = 3306
    REDIS_SENSOR_PORT: int = 6379
    # impacket gives real SMB2 share interaction (read/list/write) and still
    # captures NetNTLMv2 material. raw keeps the legacy negotiation-only probe.
    SMB_SENSOR_ENGINE: str = "impacket"
    SMB_SHARE_NAME: str = "auto"
    SMB_SERVER_NAME: str = "auto"
    # Profile-only listeners (K2): the profile file declares services, ports
    # and protocol settings; SENSOR_PROTOCOLS is legacy and no longer read by
    # the sensor runner.
    SENSOR_PROFILE: str = "web-api"
    # K3: runner telemetry heartbeat interval and staleness threshold.
    SENSOR_HEARTBEAT_INTERVAL_S: int = 30
    SENSOR_TELEMETRY_STALE_S: int = 90
    SENSOR_BIND_HOST: str = "0.0.0.0"
    SENSOR_PROTOCOLS: str = "ssh,http"
    # FTP passive data channel. The range must also be published by the
    # explicit honeypot overlay; the advertised host is the address the client
    # can reach (not the container's 172.x address).
    FTP_PASV_MIN_PORT: int = 30000
    FTP_PASV_MAX_PORT: int = 30009
    FTP_PASV_ADVERTISE_HOST: str = ""
    # Key used to sign the desired configuration returned to a sensor node.
    # Empty falls back to SECRET_KEY; set a dedicated value in production.
    SENSOR_CONFIG_SIGNING_KEY: str = ""

    # File intelligence (4.2.x). Static analysis is always local. Object
    # storage is local by default; `s3` uses any S3-compatible endpoint
    # (AWS, MinIO, Ceph). Detonation is opt-in and never runs in this process.
    FILE_ANALYSIS_ENABLED: bool = True
    FILE_ANALYSIS_MAX_BYTES: int = 64 * 1024 * 1024
    FILE_ANALYSIS_TIMEOUT_S: int = 30
    FILE_ANALYSIS_STORAGE_DIR: str = ""
    FILE_ANALYSIS_POLL_INTERVAL_S: float = 1.0
    FILE_ANALYSIS_MAX_CONCURRENT: int = 2
    OBJECT_STORE_BACKEND: str = "local"
    OBJECT_STORE_S3_BUCKET: str = ""
    OBJECT_STORE_S3_PREFIX: str = "kraken-samples"
    OBJECT_STORE_S3_ENDPOINT: str = ""
    OBJECT_STORE_S3_ACCESS_KEY: str = ""
    OBJECT_STORE_S3_SECRET_KEY: str = ""
    OBJECT_STORE_S3_REGION: str = ""
    OBJECT_STORE_S3_USE_SSL: bool = True
    DETONATION_ENABLED: bool = False
    # native: Kraken-owned managed QEMU/KVM runtime (default)
    # http/cape: optional legacy external providers kept opt-in for compatibility
    DETONATION_PROVIDER: str = "native"
    DETONATION_URL: str = ""
    DETONATION_TOKEN: str = ""
    DETONATION_TIMEOUT_S: float = 120.0
    DETONATION_POLL_INTERVAL_S: float = 1.0
    CAPE_URL: str = ""
    CAPE_API_TOKEN: str = ""
    CAPE_MACHINE: str = ""
    CAPE_POLL_INTERVAL_S: float = 5.0

    # Deception high-interaction VM runtime (K3b, Deception lane only).
    # Disabled by default: KVM readiness never starts a VM by itself.  The
    # operator supplies a qcow2 cloud image (never stored in the repo) and an
    # optional cloud-init NoCloud seed ISO.  Analysis dynamic_analysis remains
    # unavailable and is not controlled by these settings.
    DECEPTION_VM_ENABLED: bool = False
    DECEPTION_VM_BASE_IMAGE: str = ""
    DECEPTION_VM_SEED_ISO: str = ""
    DECEPTION_VM_WORK_DIR: str = ""
    DECEPTION_VM_BIND_HOST: str = "127.0.0.1"
    DECEPTION_VM_GUEST_PORT: int = 22
    DECEPTION_VM_EXTRA_PORTS: str = ""
    DECEPTION_VM_MEMORY_MB: int = 2048
    DECEPTION_VM_CPUS: int = 1
    DECEPTION_VM_TTL_SECONDS: int = 900

    # Rate limiting
    RATE_LIMIT_LOGIN: str = "10/minute"
    RATE_LIMIT_INGEST: str = "200/minute"
    RATE_LIMIT_DEFAULT: str = "60/minute"
    RATE_LIMIT_EXPORT: str = "30/minute"

    # CORS — comma-separated origins, e.g. "https://mydomain.com,https://other.com"
    CORS_ORIGINS: str = "http://localhost:8000"

    # Body limit
    MAX_BODY_SIZE: int = 65_536

    # Sandbox API (sensors -> app via HTTP instead of Docker socket)
    SANDBOX_API_URL: str = "http://kraken_app:8000/api/v1/containers"

    # Security
    BCRYPT_ROUNDS: int = 12

    class Config:
        env_file = ".env"
        case_sensitive = True

    def validate_secrets(self):
        """Auto-generate secrets only in DEBUG; refuse placeholders and weak keys."""
        if (self.OBJECT_STORE_BACKEND or "local").lower() not in ("local", "s3"):
            print("❌ OBJECT_STORE_BACKEND must be local or s3.")
            sys.exit(1)
        if (self.OBJECT_STORE_BACKEND or "local").lower() == "s3" and not self.OBJECT_STORE_S3_BUCKET:
            print("❌ OBJECT_STORE_S3_BUCKET is required when OBJECT_STORE_BACKEND=s3.")
            sys.exit(1)
        provider = (self.DETONATION_PROVIDER or "native").strip().lower()
        if provider not in ("http", "cape", "native"):
            print("❌ DETONATION_PROVIDER must be http, cape or native.")
            sys.exit(1)
        if self.DETONATION_ENABLED and provider == "http" and not self.DETONATION_URL:
            print("❌ DETONATION_URL is required when DETONATION_ENABLED=true and DETONATION_PROVIDER=http.")
            sys.exit(1)
        if self.DETONATION_ENABLED and provider == "cape" and not self.CAPE_URL:
            print("❌ CAPE_URL is required when DETONATION_ENABLED=true and DETONATION_PROVIDER=cape.")
            sys.exit(1)
        markers = ("changeme", "change-me", "replace-with", "please_change", "example", "dummy")
        for name, value in (("SECRET_KEY", self.SECRET_KEY), ("INTERNAL_API_KEY", self.INTERNAL_API_KEY)):
            if value and any(marker in value.lower() for marker in markers):
                print(f"❌ {name} contains a known placeholder; generate a random value.")
                sys.exit(1)
        if not self.SECRET_KEY or len(self.SECRET_KEY) < 32:
            if self.DEBUG:
                self.SECRET_KEY = secrets.token_hex(32)
                logger.warning("Auto-generated SECRET_KEY for DEBUG mode (value not logged).")
            else:
                print("❌ SECRET_KEY not configured. Set a random value of at least 32 characters.")
                sys.exit(1)
        if not self.INTERNAL_API_KEY or len(self.INTERNAL_API_KEY) < 32:
            if self.DEBUG:
                self.INTERNAL_API_KEY = secrets.token_hex(32)
                logger.warning("Auto-generated INTERNAL_API_KEY for DEBUG mode.")
            else:
                print("❌ INTERNAL_API_KEY not configured. Set a random value of at least 32 characters.")
                sys.exit(1)
        if self.AEGIS_INGEST_ENABLED:
            if not self.AEGIS_INGEST_URL or not self.AEGIS_INGEST_KEY:
                print("❌ AEGIS_INGEST_URL and AEGIS_INGEST_KEY are required when AEGIS_INGEST_ENABLED=true.")
                sys.exit(1)
            if len(self.AEGIS_INGEST_SECRET) < 32:
                print("❌ AEGIS_INGEST_SECRET must be at least 32 characters.")
                sys.exit(1)
        if self.KRAKEN_SSO_ENABLED:
            if len(self.KRAKEN_SSO_SECRET) < 32:
                print("❌ KRAKEN_SSO_SECRET must be at least 32 characters when KRAKEN_SSO_ENABLED=true.")
                sys.exit(1)
            if self.KRAKEN_SSO_SECRET == self.SECRET_KEY:
                print("❌ KRAKEN_SSO_SECRET must be distinct from SECRET_KEY.")
                sys.exit(1)

    def aegis_total_configured(self) -> bool:
        return bool((self.AEGIS_TOTAL_URL or "").strip() and (self.AEGIS_TOTAL_KEY or "").strip())

    def detonation_provider(self) -> str:
        return (self.DETONATION_PROVIDER or "native").strip().lower()

    def _native_runtime_ready(self) -> bool:
        try:
            from app.services.vm_preflight import run_vm_preflight

            vm = run_vm_preflight()
        except Exception:
            return False
        if not isinstance(vm, dict):
            return False
        if vm.get("runtime_implemented") is not True or vm.get("available") is not True:
            return False
        profiles = vm.get("profiles") if isinstance(vm.get("profiles"), dict) else {}
        dynamic = profiles.get("dynamic_analysis") if isinstance(profiles.get("dynamic_analysis"), dict) else {}
        if str(dynamic.get("status") or "").strip().lower() != "available":
            return False
        egress = vm.get("egress_policy")
        return isinstance(egress, dict) and egress.get("verified") is True

    def detonation_configured(self) -> bool:
        if not self.DETONATION_ENABLED:
            return False
        provider = self.detonation_provider()
        if provider == "native":
            return self._native_runtime_ready()
        if provider == "cape":
            return bool((self.CAPE_URL or "").strip())
        return bool((self.DETONATION_URL or "").strip())

    def detonation_label(self) -> str:
        provider = self.detonation_provider()
        if provider == "native":
            return "Kraken dynamic (native)"
        if provider == "cape":
            return "CAPEv2 dynamic"
        if provider == "http":
            return "Sandbox detonation"
        return "Dynamic sandbox"

    def base_path(self) -> str:
        """Normalised public prefix ('' or '/kraken')."""
        path = (self.PUBLIC_BASE_PATH or "").strip().rstrip("/")
        if path and not path.startswith("/"):
            path = "/" + path
        return path

    def get_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    def ensure_dirs(self):
        Path(self.DATA_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.MALWARE_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.LOGS_DIR).mkdir(parents=True, exist_ok=True)


settings = Settings()
