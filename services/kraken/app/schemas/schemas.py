from pydantic import BaseModel, computed_field, field_validator, Field
from typing import Optional, List
from datetime import datetime
import ipaddress

from app.core.redaction import redact_command


# ── Auth ──────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: Optional[str] = None
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class SsoRequest(BaseModel):
    token: str = Field(..., min_length=20, max_length=8192)


# ── User ──────────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
    password: str = Field(..., min_length=8, max_length=128)
    # `is_admin` non esiste piu' nel contratto: il primo admin nasce solo
    # dallo script locale, mai da una richiesta HTTP pubblica.
    model_config = {"extra": "forbid"}


class UserOut(BaseModel):
    id: int
    username: str
    is_active: bool
    is_admin: bool
    role: str = "viewer"
    created_at: datetime

    model_config = {"from_attributes": True}


class UserUpdate(BaseModel):
    role: Optional[str] = Field(None, pattern=r"^(viewer|analyst|admin)$")
    is_active: Optional[bool] = None

    model_config = {"extra": "forbid"}


# ── Nested ────────────────────────────────────────────────────────────────────

class CredentialAttemptOut(BaseModel):
    id: int
    username: Optional[str]
    success: bool
    timestamp: datetime
    password_present: bool = False
    ntlm_hash_present: bool = False

    model_config = {"from_attributes": True}


class AttackCommandOut(BaseModel):
    id: int
    command: str
    timestamp: datetime

    model_config = {"from_attributes": True}

    @field_validator("command")
    @classmethod
    def _redact_command(cls, value: str) -> str:
        # Legacy rows may predate ingest-time redaction; never emit a literal
        # secret from the detail endpoint.
        return redact_command(value)


class MalwareSampleOut(BaseModel):
    id: int
    filename: str
    sha256: str
    size: Optional[int] = None
    timestamp: Optional[datetime] = None

    model_config = {"from_attributes": True}


# ── Events ────────────────────────────────────────────────────────────────────

class AttackEventOut(BaseModel):
    id: int
    session_id: str
    attacker_ip: str
    attacker_port: Optional[int]
    sensor_type: str
    sensor_port: Optional[int]
    timestamp_start: datetime
    timestamp_end: Optional[datetime]
    country: Optional[str]
    city: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    asn: Optional[str]
    isp: Optional[str]
    is_known_threat: bool
    threat_tags: Optional[str]
    commands: List[AttackCommandOut] = []
    credentials: List[CredentialAttemptOut] = []
    malware_samples: List[MalwareSampleOut] = []

    model_config = {"from_attributes": True}

    @computed_field
    @property
    def context(self) -> str:
        """Sensor traffic vs lab context, derived from threat_tags."""
        return "lab" if (self.threat_tags or "") == "lab" else "sensor"


class AttackEventSummary(BaseModel):
    id: int
    session_id: str
    attacker_ip: str
    sensor_type: str
    timestamp_start: datetime
    country: Optional[str]
    city: Optional[str]
    is_known_threat: bool
    threat_tags: Optional[str] = None

    model_config = {"from_attributes": True}


# ── Stats ─────────────────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_attacks: int
    attacks_today: int
    unique_ips: int
    top_countries: List[dict]
    top_sensors: List[dict]
    attacks_over_time: List[dict]
    geo_points: List[dict]


# ── Sensor telemetry ingest ───────────────────────────────────────────────────

_ALLOWED_SENSORS = {
    "ssh", "http", "ftp", "telnet", "smtp", "rdp", "smb", "mysql", "redis",
}


class SensorEventIn(BaseModel):
    sensor_type: str = Field(..., max_length=32)
    attacker_ip: str = Field(..., max_length=45)
    attacker_port: int = Field(..., ge=1, le=65535)
    sensor_port: int = Field(..., ge=1, le=65535)
    session_id: str = Field(..., min_length=8, max_length=64)
    username: Optional[str] = Field(None, max_length=128)
    password: Optional[str] = Field(None, max_length=256)
    # Outcome reported by sensors that can prove it (RDP access granted vs
    # AUTHFAIL); None keeps the legacy CredentialAttempt default False.
    credential_success: Optional[bool] = None
    # NetNTLMv2 response captured by the SMB sensor. It is a challenge
    # response, not a reusable plaintext credential.
    ntlm_hash: Optional[str] = Field(None, max_length=1024)
    commands: Optional[List[str]] = Field(default_factory=list)
    # ``sensor`` is a real honeypot; ``lab`` is a shadow scenario. The Brain
    # must keep them distinguishable: a lab event is evidence, not an attack
    # against production.
    context: str = Field("sensor", pattern=r"^(sensor|lab)$")
    run_id: Optional[str] = Field(None, max_length=64)
    scenario_id: Optional[str] = Field(None, max_length=64)
    topology_id: Optional[str] = Field(None, max_length=64)
    # Cap applied in the validator (200 commands) instead of rejecting a
    # slightly oversized sensor batch with a 422.

    @field_validator("sensor_type")
    @classmethod
    def validate_sensor_type(cls, v: str) -> str:
        if v.lower() not in _ALLOWED_SENSORS:
            raise ValueError(f"sensor_type must be one of {_ALLOWED_SENSORS}")
        return v.lower()

    @field_validator("attacker_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("Invalid IP address format")
        return v

    @field_validator("commands")
    @classmethod
    def truncate_commands(cls, v: Optional[List[str]]) -> List[str]:
        if v is None:
            return []
        return [cmd[:512] for cmd in v[:200]]


# ── Sensor telemetry (K3) ────────────────────────────────────────────────────

_SENSOR_TELEMETRY_NAMES = (
    "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis",
)
_SENSOR_TELEMETRY_BUCKETS = (*_SENSOR_TELEMETRY_NAMES, "unknown")


class SensorTelemetryItem(BaseModel):
    # ``unknown`` is the bounded bucket for malformed sensor labels reported
    # by the runner; keeping it accepted prevents one bad label from rejecting
    # the whole telemetry snapshot (and hiding the drop).
    sensor: str = Field(
        ..., pattern=r"^(ssh|http|ftp|telnet|smb|rdp|smtp|mysql|redis|unknown)$"
    )
    listener_up: bool = False
    listener_reason: Optional[str] = Field(None, max_length=200)
    connections: int = Field(0, ge=0, le=1_000_000_000)
    events_ingested: int = Field(0, ge=0, le=1_000_000_000)
    events_dropped: int = Field(0, ge=0, le=1_000_000_000)
    last_event_at: Optional[float] = None
    last_ingest_at: Optional[float] = None
    last_error: Optional[str] = Field(None, max_length=200)
    ingest_latency_seconds: float = Field(0.0, ge=0, le=3600)
    max_ingest_latency_seconds: float = Field(0.0, ge=0, le=3600)


class SensorTelemetryIn(BaseModel):
    node_id: Optional[str] = Field(None, max_length=64, pattern=r"^[A-Za-z0-9_.-]*$")
    profile: str = Field("", max_length=64)
    version: str = Field("", max_length=32)
    enabled: List[str] = Field(default_factory=list, max_length=32)
    sensors: List[SensorTelemetryItem] = Field(default_factory=list, max_length=32)

    @field_validator("enabled")
    @classmethod
    def normalize_enabled(cls, v: List[str]) -> List[str]:
        return [str(name).lower() for name in v if str(name).lower() in _SENSOR_TELEMETRY_NAMES]

    @field_validator("sensors")
    @classmethod
    def unique_sensors(cls, v: List[SensorTelemetryItem]) -> List[SensorTelemetryItem]:
        seen = set()
        result = []
        for item in v:
            if item.sensor in seen:
                continue
            seen.add(item.sensor)
            result.append(item)
        return result
