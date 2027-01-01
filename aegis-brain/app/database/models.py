from app.core.severity import SEV_INFO, SEV_MEDIUM
import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from sqlalchemy import String, Integer, Boolean, DateTime, Text, ForeignKey, Float, BigInteger, JSON, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func
from app.database.base import Base

def utc_now():
    return datetime.now(timezone.utc)

class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_users_oidc_identity"),
    )
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(500), nullable=False)
    role: Mapped[str] = mapped_column(String(50), nullable=False, default="user")
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Incrementato al reset password: ogni JWT con un "ver" precedente muore.
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Identità OIDC: il subject è stabile anche se l'email cambia. Le colonne
    # restano NULL per gli account locali (break-glass e CLI).
    oidc_subject: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    oidc_issuer: Mapped[Optional[str]] = mapped_column(String(512), nullable=True, index=True)
    encrypted_dek: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    
    notes: Mapped[List["Note"]] = relationship(back_populates="user", cascade="all, delete-orphan")

class Note(Base):
    __tablename__ = "notes"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    mood: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    tags: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    
    user: Mapped["User"] = relationship(back_populates="notes")

class AIThread(Base):
    __tablename__ = "ai_threads"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="Security Investigation")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

class AIMessage(Base):
    __tablename__ = "ai_messages"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    thread_id: Mapped[int] = mapped_column(ForeignKey("ai_threads.id"), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    model: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    # Saved context citations and the lightweight summary (scope/counts) for
    # auditability of an AI answer. Nullable for messages created before 0032.
    citations: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy import UniqueConstraint

class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("hostname", "os_type", name="uq_agent_hostname_os"),
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    os_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    agent_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    capabilities: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    isolated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    meta: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    device_token_hash: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.agent_id"), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    parent_pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    parent_process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    process_name: Mapped[str] = mapped_column(String(255), nullable=False)
    process_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    # Contesto strutturato dell'alert (endpoint remoto, conteggio connessioni,
    # processi possessori, command line...): la description resta leggibile,
    # l'evidence e' la parte che un analista puo' interrogare. Nullable perche'
    # gli alert pre-0019 e alcune sorgenti (Sigma) non la popolano ancora.
    evidence: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    is_resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Aggregazione su finestra: gli eventi equivalenti aggiornano l'alert
    # esistente (seen_count/first_seen/last_seen) invece di crearne uno nuovo.
    dedup_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    seen_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # MITRE ATT&CK mapping (populated from CustomRule or enrichment)
    mitre_tactic_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_tactic_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    mitre_technique_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    # relation
    agent: Mapped["Agent"] = relationship()

class Telemetry(Base):
    __tablename__ = "telemetry"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.agent_id"), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    cpu_usage: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ram_usage: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    disk_free: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    disk_total: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    network_sent: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    network_received: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    processes: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ip_local: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    ip_public: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    geo_country: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    geo_city: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    users: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(JSON, nullable=True)
    network_flows: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(JSON, nullable=True)

class FlowRecord(Base):
    """One NETWORK_FLOW observation (WS-R producer or WS-NF collector).

    Metadata only by contract: 5-tuple, direction, state, counters,
    optional owner/DNS/exporter. There is no content column and there
    never will be one on this table.
    """
    __tablename__ = "flow_records"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    exporter: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    flow_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    flow_proto: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    direction: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    flow_state: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    flow_bytes: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    flow_packets: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    owner_process: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    dns_qname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    flow_sensor: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    flow_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class OSINTReport(Base):
    __tablename__ = "osint_reports"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    query: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(100), nullable=False)
    data: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    cached_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class APIKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    # Le chiavi di servizio (shipper/firewall) non appartengono a un utente.
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    hashed_key: Mapped[str] = mapped_column(String(512), nullable=False, unique=True, index=True)
    scopes: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    # Sorgente consentita: None = tutte (solo chiave globale/admin).
    source: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class CustomRule(Base):
    __tablename__ = "custom_rules"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    target_field: Mapped[str] = mapped_column(String(100), nullable=False)
    pattern: Mapped[str] = mapped_column(String(500), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default=SEV_MEDIUM)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # MITRE ATT&CK mapping
    mitre_tactic_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Logic type: "simple" (default) or "and"/"or" for multi-condition
    logic_type: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)

    # AND/OR conditions (JSON array of {target_field, pattern, operator})
    conditions: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    # Whitelist: hostnames/IPs to exclude
    whitelist: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    # Auto-remediation action
    auto_remediation: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)

    # Counter / tracking
    trigger_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_triggered: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    agent_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), ForeignKey("agents.agent_id", ondelete="CASCADE"), nullable=False)
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

class DiscoveredHost(Base):
    __tablename__ = "discovered_hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    os_guess: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    os_confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="unknown", nullable=False)
    open_ports: Mapped[Optional[List[int]]] = mapped_column(JSON, nullable=True)
    source: Mapped[str] = mapped_column(String(50), default="scan", nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

class ThreatReport(Base):
    __tablename__ = "threat_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    recommended_actions: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    osint_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ai_analysis: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_auto_generated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

class IPReputation(Base):
    __tablename__ = "ip_reputations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(30), default="unknown", nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source: Mapped[str] = mapped_column(String(100), default="manual", nullable=False)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

class Playbook(Base):
    __tablename__ = "playbooks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    
    # Trigger conditions
    trigger_event_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    trigger_severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    trigger_process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    trigger_condition: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    actions: Mapped[List["PlaybookAction"]] = relationship(back_populates="playbook", cascade="all, delete-orphan")

class PlaybookAction(Base):
    __tablename__ = "playbook_actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[int] = mapped_column(ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False)
    action_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    params: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    # Livello di autonomia per azione: "recommended" (default, nessuna
    # esecuzione senza approvazione) oppure "auto" (opt-in esplicito, valido
    # solo per azioni circoscritte e reversibili).
    autonomy: Mapped[str] = mapped_column(String(20), default="recommended", server_default="recommended", nullable=False)
    order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    playbook: Mapped["Playbook"] = relationship(back_populates="actions")

class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[int] = mapped_column(ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False)
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    triggered_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    result: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

class IntegrationSetting(Base):
    """Chiavi API di integrazione (provider OSINT ecc.) cifrate con il KEK.

    Scope: chiavi di SERVIZIO (una per deployment), non per-utente: per questo
    non usano il DEK per-utente del VaultX ma encrypt_value/decrypt_value.
    La risoluzione runtime è env -> override DB: chiave in env ha precedenza
    (12-factor), l'override in DB serve quando non vuoi toccare il .env o
    fare restart del container.
    """
    __tablename__ = "integration_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class AppSetting(Base):
    """Impostazioni di deployment NON segrete, modificabili dalla UI.

    Perché non in `integration_settings`: quella è cifrata ed esiste per le
    chiavi API. Provider AI, modello o simili non sono segreti, e tenerli
    cifrati renderebbe illeggibile il DB per debug e la UI incapace di
    mostrarli. Qui vivono solo valori leggibili, con la precedenza dichiarata
    dal servizio (`app_settings.py`): env esplicito > DB > default.
    """
    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class YaraRule(Base):
    """Regola YARA gestita dal SOC, spedita agli agenti su scansione.

    Perché in DB e non su filesystem: la regola deve viaggiare sul canale
    comandi (brain -> agente) e vuole ciclo di vita (attiva/disattiva,
    audit, chi l'ha creata) — il DB lo dà gratis.

    Le regole arrivate da un feed firmato restano riconoscibili (`managed`,
    `source`, `source_version`): un aggiornamento automatico non deve mai
    sovrascrivere una regola scritta a mano dal SOC.
    """
    __tablename__ = "yara_rules"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), index=True)
    content: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(default=True)
    severity: Mapped[str] = mapped_column(String(20), default="high", nullable=False, server_default="high")
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tags: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    source: Mapped[str] = mapped_column(String(255), default="manual", nullable=False, server_default="manual", index=True)
    source_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    checksum: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    managed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, server_default="false")
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class YaraFeedState(Base):
    """Ultimo esito di ogni feed YARA configurato.

    Lo stato è separato dalle regole: un feed irraggiungibile o con firma
    invalida deve essere visibile in UI senza disattivare le firme già
    importate. `url` è la chiave stabile; il contenuto delle regole resta in
    `yara_rules`.
    """
    __tablename__ = "yara_feed_state"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(String(2048), unique=True, nullable=False, index=True)
    feed_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    key_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    etag: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_modified: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    bundle_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    rules_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class SyslogEvent(Base):
    __tablename__ = "syslog_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    facility: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    severity: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    app_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    processed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


# ─── M1: modern deploy (Falcon-style one-liner + job queue) ────────────
# NOTE: agent_id kept as String(36) on purpose for SQLite/aio tests compat
# (Agent.agent_id uses PG UUID which is Postgres-only).

class RememberDevice(Base):
    """Token "Mantieni l'accesso su questo dispositivo" (remember-me).

    Modello GitHub/Google: il cookie contiene SOLO il token opaco; sul server
    c'e' solo l'hash (sha256), quindi il dump del DB non permette di spacciarsi
    per un dispositivo. Revocabile singolarmente dal pannello Users. La
    revoca dell'account (active=False) invalida tutti i remember-token
    dell'utente perche' la validazione passa da get_current_user.
    """
    __tablename__ = "remember_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    device_label: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EnrollToken(Base):
    """Short-lived single-use enrollment tokens for one-liner install.

    Replaces the static AGENT_ENROLL_KEY for interactive installs.
    The static key stays valid as fallback for headless/IoT provisioning.
    """
    __tablename__ = "enroll_tokens"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    label: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    agent_type: Mapped[str] = mapped_column(String(50), default="unified", nullable=False)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    used_agent_types: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    install_config: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DeployJob(Base):
    """Mass deploy job: N targets, server-side execution, WS-streamable logs.

    Credentials are NEVER persisted: only a transient reference + username
    (for audit) is stored. Passwords live only in the worker memory.
    """
    __tablename__ = "deploy_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_type: Mapped[str] = mapped_column(String(50), default="unified", nullable=False)
    agent_version: Mapped[str] = mapped_column(String(50), default="latest", nullable=False)
    targets: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    # per-target status: {ip: {status, log, updated_at}}
    status: Mapped[str] = mapped_column(String(30), default="queued", nullable=False)
    results: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class AgentRepointRequest(Base):
    """Two-person approved, signed Brain re-point for a Go agent.

    The request captures the URL agents currently pin; a second admin approves
    it and the Brain signs the canonical REPOINT_BRAIN payload with the Ed25519
    manifest key. The agent verifies the signature with its pinned manifest
    public key, stages the change and re-enrolls on restart using a host-bound
    single-use token from the target Brain.
    """
    __tablename__ = "agent_repoint_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    current_brain_url: Mapped[str] = mapped_column(String(512), nullable=False)
    new_brain_url: Mapped[str] = mapped_column(String(512), nullable=False)
    new_manifest_pubkey: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)
    requested_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    requested_by_username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    approved_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_by_username: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    nonce: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    signed_payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    signature: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    ack_details: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    command_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    queued_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    acked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class DeployCredential(Base):
    """Ephemeral credential reference for a DeployJob.

    Only the username + vault pointer is stored. The secret itself must be
    supplied per-request (modal) or resolved server-side from VaultX at
    execution time with a 60s lease, then wiped from memory.
    """
    __tablename__ = "deploy_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("deploy_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(255), nullable=False)
    method: Mapped[str] = mapped_column(String(20), default="ssh", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ─── M2: Aegis Total (internal static analyzer) ─────────────────────────
# Non e' un decompilatore: il "preview" mostra il contenuto del file caricato
# (utile per script e sorgenti), i binari si leggono per struttura (sezioni,
# entropia, import, firma, stringhe, IOC), non per codice.

AEGIS_TOTAL_DISCLAIMER = (
    "Aegis Total mostra metadati, disassemblato/decompilato approssimativo e IOC "
    "a solo scopo difensivo (DFIR, threat-intel, audit su sistemi di cui hai "
    "autorizzazione). Caricando dichiari di averne diritto. Vietato usare il "
    "servizio per rimuovere protezioni, generare crack/serial o violare IP altrui. "
    "Le analisi sono registrate. Uso improprio = ban + segnalazione."
)


class TotalReport(Base):
    """Aggregated file/project analysis report (dedup by sha256)."""
    __tablename__ = "total_reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    kind: Mapped[str] = mapped_column(String(30), default="file", nullable=False)
    score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    verdict: Mapped[str] = mapped_column(String(30), default="unknown", nullable=False)
    engines: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    files: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(JSON, nullable=True)
    sbom: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    disclaimer_accepted_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ─── SOC incidents (commercial triage: group alerts, status, assignee) ──

INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
from app.core.severity import SEVERITY_RANK  # noqa: E402,F401  (re-export for incidents API)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default=SEV_MEDIUM, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="open", nullable=False)
    assignee_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    agent_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    attached_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RevokedCert(Base):
    """Revoca persistita in DB con audit (Fase 4). File `revoked.txt` resta fallback."""
    __tablename__ = "revoked_certs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    serial: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    fingerprint: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    revoked_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ─── SIEM v4: store eventi normalizzati + registro sorgenti ─────────────────
# `extra` conserva TUTTI i campi sorgente (es. `win.ServiceName`, `conn_state`):
# è ciò che permette a una regola Sigma di trovare il dato senza che lo schema
# unificato debba avere una colonna per ogni prodotto.
#
# In produzione la tabella è RANGE-partizionata per mese (vedi migrazione
# 0013_siem_ingest): retention = DROP PARTITION invece di DELETE su milioni di
# righe. Il modello non dichiara la partizione perché la stessa tabella deve
# poter nascere da `create_all` negli ambienti di test; l'app non dipende mai
# dalla partizione (la crea `siem_store.ensure_monthly_partitions`).

class SiemEvent(Base):
    __tablename__ = "siem_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=SEV_INFO, index=True)
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    user_domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    process_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    parent_process_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    parent_pid: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    process_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    command_line: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    src_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    http_method: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    http_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    dns_query: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    signature: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    signature_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    message_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # Testo aggregato su cui gira la ricerca libera (bounded lato app).
    search_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    extra: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DeceptionSession(Base):
    """Stato aggregato di una sessione deception ricevuta da Kraken.

    Il Brain non legge il DB Kraken: questa tabella è la sua copia dei metadati
    necessari alla timeline e alla correlazione multi-sensore. Non contiene
    credenziali, sample o comandi eseguibili.
    """
    __tablename__ = "deception_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    sensor: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    context: Mapped[str] = mapped_column(String(16), default="sensor", nullable=False, index=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    run_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    scenario_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    topology_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class LogSource(Base):
    """Sorgente di log configurata: nome, parser e statistiche di ingestione."""
    __tablename__ = "log_sources"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parser: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    events_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    events_invalid: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_event_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# Register the setup-token table on Base.metadata for Alembic and tests.
from app.models.setup_token import SetupToken  # noqa: E402,F401


class Suppression(Base):
    """Governed rule suppression: mandatory TTL, reason and audit fields.

    A suppression is deliberately narrower than disabling a rule: the rule
    keeps running, the count of hidden alerts is visible, and the row expires.
    """
    __tablename__ = "suppressions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scope: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_suppressed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class SocSavedQuery(Base):
    """Saved SOC pivot/aggregate/investigation query owned by a user."""
    __tablename__ = "soc_saved_queries"
    __table_args__ = (
        UniqueConstraint("user_id", "name", name="uq_soc_saved_queries_user_name"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    params: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_shared: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocHuntingCase(Base):
    """Analyst hunting workspace anchored to an alert/incident or hypothesis."""
    __tablename__ = "soc_hunting_cases"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False, index=True)
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocHuntingHypothesis(Base):
    """Immutable version of a hunting hypothesis (one row per revision)."""
    __tablename__ = "soc_hunting_hypotheses"
    __table_args__ = (
        UniqueConstraint("case_id", "version", name="uq_soc_hunting_hypothesis_case_version"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocHuntingQuestion(Base):
    """Open question that blocks or guides the hunting loop."""
    __tablename__ = "soc_hunting_questions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False, index=True)
    answer: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    linked_entity_type: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    linked_entity_value: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocHuntingRun(Base):
    """Bounded hunting run with its comparable result reference set."""
    __tablename__ = "soc_hunting_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    hypothesis_version_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True, index=True
    )
    saved_query_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_saved_queries.id", ondelete="SET NULL"), nullable=True
    )
    query_type: Mapped[str] = mapped_column(String(32), nullable=False)
    query: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    summary: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    result_refs: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    result_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    refs_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocHuntingEvidence(Base):
    """Evidence linked to a case, run, hypothesis and optionally an alert."""
    __tablename__ = "soc_hunting_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("soc_hunting_runs.id", ondelete="SET NULL"), nullable=True)
    hypothesis_version_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True
    )
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    store: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    event_ref: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    entity_type: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    entity_value: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    label: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocDetectionProposal(Base):
    """Draft detection proposal from hunting; never auto-creates/activates rules."""
    __tablename__ = "soc_detection_proposals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    hypothesis_version_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True
    )
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default=SEV_MEDIUM, nullable=False)
    target_field: Mapped[str] = mapped_column(String(64), nullable=False)
    pattern: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    conditions: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="draft", nullable=False, index=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocDetectionProposalTransition(Base):
    """Audited lifecycle transition with mandatory corpus backtest and version diff."""
    __tablename__ = "soc_detection_proposal_transitions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        ForeignKey("soc_detection_proposals.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    actor_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    backtest_report: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    rule_diff: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocHuntSchedule(Base):
    """Opt-in schedule that runs a saved hunting query and tracks result hash."""
    __tablename__ = "soc_hunt_schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    saved_query_id: Mapped[int] = mapped_column(
        ForeignKey("soc_saved_queries.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=3600)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_result_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_result_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocHuntScheduleRun(Base):
    """Bounded schedule execution record with hash comparison and case note link."""
    __tablename__ = "soc_hunt_schedule_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    schedule_id: Mapped[int] = mapped_column(
        ForeignKey("soc_hunt_schedules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    run_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_hunting_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    saved_query_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_saved_queries.id", ondelete="SET NULL"), nullable=True
    )
    result_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    result_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    previous_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    previous_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    change_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("soc_hunting_evidence.id", ondelete="SET NULL"), nullable=True
    )
    error: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocIngestSlo(Base):
    """Per-source ingest SLO thresholds evaluated by the read-only health report."""
    __tablename__ = "soc_ingest_slos"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(
        ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    source_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    stale_after_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    min_recent_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_invalid_ratio: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    updated_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocIngestHealthSnapshot(Base):
    """Point-in-time per-source health, lag, drop and SLO breach history."""
    __tablename__ = "soc_ingest_health_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    age_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    lag_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    recent_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    events_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    events_invalid: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    events_dropped: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    invalid_ratio: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    slo_status: Mapped[str] = mapped_column(String(24), default="not_configured", nullable=False)
    compliant: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    breaches: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    slo_config: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SocCorrelationRule(Base):
    """Versioned correlation rule over normalized SIEM events; immutable definition per row."""
    __tablename__ = "soc_correlation_rules"
    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_soc_correlation_rule_name_version"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default=SEV_MEDIUM, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    stages: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SocCorrelationMatch(Base):
    """Emitted correlation match with stable dedupe key and linked alert."""
    __tablename__ = "soc_correlation_matches"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[int] = mapped_column(
        ForeignKey("soc_correlation_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(512), nullable=False)
    alert_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    evidence: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
