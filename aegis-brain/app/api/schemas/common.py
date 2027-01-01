from annotated_types import MaxLen
from pydantic import (BaseModel, ConfigDict, Field, alias_generators,
                      BeforeValidator, model_validator)
from typing import Optional, List, Dict, Any, Annotated
from datetime import datetime
from uuid import UUID

from app.core.redaction import CONTROL_TAG, strip_control_chars

# Marcatore di troncatura: finisce in `quality` (es. 'truncated:command_line').
TRUNCATION_TAG = "truncated"

# Limiti di lunghezza per classe schema, calcolati una sola volta. Il validatore
# gira su OGNI evento: ricostruire la mappa dei ~90 campi a ogni chiamata era
# costo puro nel percorso di ingestion ad alto volume.
_SCHEMA_STRING_LIMITS_CACHE: dict[type, dict[str, tuple[str, int]]] = {}


def _schema_string_limits(cls) -> dict[str, tuple[str, int]]:
    limits = _SCHEMA_STRING_LIMITS_CACHE.get(cls)
    if limits is None:
        limits = {}
        for name, info in cls.model_fields.items():
            max_len = next((meta.max_length for meta in info.metadata
                            if isinstance(meta, MaxLen)), None)
            if not max_len:
                continue
            limits[name] = (name, max_len)
            if info.alias:
                limits[info.alias] = (name, max_len)
        _SCHEMA_STRING_LIMITS_CACHE[cls] = limits
    return limits

# Helper to ensure UUIDs are treated as strings in responses
UUIDStr = Annotated[UUID, BeforeValidator(lambda v: str(v) if isinstance(v, UUID) else v)]

class BaseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

class UserOut(BaseSchema):
    id: int
    username: str
    email: str
    role: str
    active: bool
    created_at: datetime

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut

class NoteCreate(BaseModel):
    title: str = Field(..., max_length=255)
    content: str = Field(..., max_length=10000)
    mood: Optional[str] = Field(None, max_length=20)
    tags: Optional[List[str]] = Field(None, max_length=20)

class NoteOut(BaseSchema):
    id: int
    title: str
    content: str
    mood: Optional[str] = None
    tags: Optional[List[str]] = None

class AlertResponse(BaseSchema):
    id: int
    agent_id: UUIDStr
    # Nome host leggibile: senza, il triage vede "1fdcfa07" (prefisso UUID)
    # e non sa su quale macchina sia scattato l'alert.
    agent_hostname: Optional[str] = None
    timestamp: datetime
    severity: str
    pid: Optional[int] = None
    parent_pid: Optional[int] = None
    parent_process_name: Optional[str] = None
    process_name: str
    process_path: Optional[str] = None
    event_type: str
    description: str
    # Contesto strutturato. DEVE stare qui e non solo nel dettaglio: la tabella
    # alert renderizza dalle righe di LISTA, quindi senza questo campo il
    # pannello "Evidence" non comparirebbe mai (bug trovato end-to-end: la
    # response_model List[AlertResponse] scarta i campi non dichiarati).
    evidence: Optional[Dict[str, Any]] = None
    # Ultima disposition registrata dall'analista (additivo, C1).
    disposition: Optional[Dict[str, Any]] = None
    # Aggregazione su finestra degli eventi equivalenti.
    dedup_key: Optional[str] = None
    seen_count: int = 1
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    is_resolved: bool
    mitre_tactic_id: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_tactic_name: Optional[str] = None
    mitre_technique_name: Optional[str] = None


class AlertPageResponse(BaseSchema):
    """Paginated alert list with exact total for server-side search."""
    items: List[AlertResponse]
    total: int
    skip: int
    limit: int


class ResolveAlertResponse(AlertResponse):
    """PATCH resolve: campi legacy mantenuti per C1; il resolve non muta e non uccide."""
    triage_muted_seconds: int = 0
    process_killed: bool = False
    # Additivo: diagnosi read-only e evidenza della chiusura/riapertura.
    resolution: Optional[Dict[str, Any]] = None

class DetectionProfileState(BaseSchema):
    """Server-authorized detection profile read-out for fleet views."""
    profile: str = "standard"
    authorized_by: Optional[str] = None
    user_id: Optional[int] = None
    reason: str = ""
    updated_at: Optional[str] = None


class AgentResponse(BaseSchema):
    agent_id: UUIDStr
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    os_type: Optional[str] = None
    agent_type: Optional[str] = None
    agent_version: Optional[str] = None
    isolated: bool = False
    is_demo: bool = False
    last_seen: Optional[datetime] = None
    # Ultimo evento accettato per l'agente (additivo, Ember handoff #7).
    # None se non osservato: non viene inventato un timestamp.
    last_event_at: Optional[datetime] = None
    last_event_type: Optional[str] = None
    # M7 Fase 8: sito (da meta), stato e capabilities (additivi, default sicuri).
    site: str = "default"
    status: str = "unknown"
    # Certificato revocato: lo stato diventa "revoked" e non torna piu' online.
    revoked: bool = False
    capabilities: Optional[Any] = None
    # Profilo di detection autorizzato lato server (additivo, C1).
    # Default sicuro standard; il marker client non lo modifica.
    detection_profile: DetectionProfileState = Field(default_factory=DetectionProfileState)

class EventSchema(BaseModel):
    model_config = ConfigDict(
        alias_generator=alias_generators.to_camel,
        populate_by_name=True
    )

    agent_id: str = Field(..., max_length=64)
    timestamp: datetime
    event_type: str = Field(..., max_length=50)
    
    # System Info
    hostname: Optional[str] = Field(None, max_length=255)
    ip_address: Optional[str] = Field(None, max_length=45)
    os: Optional[str] = Field(None, max_length=50)
    
    # Process Info
    pid: Optional[int] = None
    parent_pid: Optional[int] = Field(None, alias="parentPid")
    parent_process_name: Optional[str] = Field(None, max_length=255, alias="parentProcessName")
    process_name: Optional[str] = Field(None, max_length=255)
    process_path: Optional[str] = Field(None, max_length=1024)
    user: Optional[str] = Field(None, max_length=255)
    file_hash: Optional[str] = Field(None, max_length=64)
    thread_count: Optional[int] = Field(None, alias="threadCount")
    
    # Metrics
    cpu_usage: Optional[float] = None
    ram_usage: Optional[float] = None
    disk_free: Optional[int] = None
    disk_total: Optional[int] = None
    network_sent: Optional[int] = None
    network_received: Optional[int] = None
    processes: Optional[List[Dict[str, Any]]] = Field(None, max_length=500)
    users: Optional[List[Dict[str, Any]]] = None
    network_flows: Optional[List[Dict[str, Any]]] = None

    # Security signals
    network_connections: Optional[List[Dict[str, Any]]] = Field(None, alias="networkConnections")

    # Fleet management: accepted in camelCase and snake_case for compatibility.
    agent_version: Optional[str] = Field(None, max_length=50, alias="agentVersion")
    capabilities: Optional[Any] = None

    # Agent-side behavioral detection (Phase 5)
    command_line: Optional[str] = Field(None, max_length=4096, alias="commandLine")
    behavioral_tags: Optional[List[str]] = Field(None, alias="behavioralTags")
    # Anomalie host: gli agenti mandano dict strutturati
    # ({"type": "HIGH_CONNECTION_COUNT_TO_IP", "ip": ..., "connection_count":
    # ..., "processes": [...]}) per popolare Alert.evidence; gli agenti già
    # installati mandano stringhe. Qui serve Any: con List[str] il dict veniva
    # respinto con 422 e l'INTERO report veniva perso (telemetria cieca a ogni
    # anomalia con l'agente aggiornato — verificato end-to-end sul brain vivo).
    anomalies: Optional[List[Any]] = Field(None, max_length=200)
    # Moduli caricati (audit: la S011 DLL-hijacking non puo' vedersi dal solo
    # process_path; i sensori futuri popolano questa lista).
    loaded_modules: Optional[List[str]] = Field(None, max_length=256, alias="loadedModules")

    # Kernel module diff (S3). A /proc/modules observation is host-level: it
    # has no loader PID and no process scope. module_action is the closed set
    # added|removed; module_load_path stays empty when Linux does not expose
    # where the module was loaded from.
    module_name: Optional[str] = Field(None, max_length=255)
    module_action: Optional[str] = Field(None, max_length=16)
    module_load_path: Optional[str] = Field(None, max_length=1024)
    module_count: Optional[int] = Field(None, ge=0)

    # NETWORK_FLOW (WS-R R1 field set; WS-NF amendment adds flow_exporter).
    # All optional: a flow with no owner still ingests, owner absent is
    # unknown, never an invented name.
    flow_id: Optional[str] = Field(None, max_length=64)
    src_ip: Optional[str] = Field(None, max_length=45)
    src_port: Optional[int] = Field(None, ge=0, le=65535)
    dst_ip: Optional[str] = Field(None, max_length=45)
    dst_port: Optional[int] = Field(None, ge=0, le=65535)
    flow_proto: Optional[str] = Field(None, max_length=16)
    direction: Optional[str] = Field(None, max_length=16)
    flow_state: Optional[str] = Field(None, max_length=16)
    flow_bytes: Optional[int] = Field(None, ge=0)
    flow_packets: Optional[int] = Field(None, ge=0)
    owner_process: Optional[str] = Field(None, max_length=255)
    dns_qname: Optional[str] = Field(None, max_length=255)
    flow_sensor: Optional[str] = Field(None, max_length=64)
    flow_exporter: Optional[str] = Field(None, max_length=255)
    flow_truncated: Optional[bool] = None

    # WS-H DECOY_ACCESS (§4 EVENT_SCHEMA_V2, four fields, frozen names).
    canary_id: Optional[str] = Field(None, max_length=64, alias="canaryId")
    decoy_path: Optional[str] = Field(None, max_length=1024, alias="decoyPath")
    access_mechanism: Optional[str] = Field(None, max_length=16, alias="accessMechanism")
    access_process: Optional[str] = Field(None, max_length=255, alias="accessProcess")

    # Event identity + sequencing (schema v2, M1 Fase 2 — tutti opzionali:
    # gli agenti legacy v1 continuano a funzionare senza questi campi).
    event_id: Optional[str] = Field(
        None, max_length=64, alias="eventId",
        description="UUID per evento, chiave di idempotenza/dedup")
    schema_version: Optional[int] = Field(None, alias="schemaVersion")
    boot_id: Optional[str] = Field(None, max_length=64, alias="bootId")
    seq: Optional[int] = Field(None, ge=0, description="Sequence per (agent_id, boot_id); negativo = corrotto, rifiutato")
    ts_monotonic_ns: Optional[int] = Field(None, alias="tsMonotonicNs")
    ts_wall_ns: Optional[int] = Field(None, alias="tsWallNs")
    proc_start_ns: Optional[int] = Field(
        None, alias="procStartNs",
        description="Start monotonico processo: con pid risolve PID reuse")
    session_id: Optional[str] = Field(None, max_length=128, alias="sessionId")
    integrity_level: Optional[str] = Field(None, max_length=64, alias="integrityLevel")
    signature: Optional[str] = Field(None, max_length=256)
    publisher: Optional[str] = Field(None, max_length=256)
    proto: Optional[str] = Field(None, max_length=16)
    direction: Optional[str] = Field(None, max_length=16)
    container_id: Optional[str] = Field(None, max_length=128, alias="containerId")
    cgroup: Optional[str] = Field(None, max_length=512)
    net_namespace: Optional[str] = Field(None, max_length=128, alias="netNamespace")
    provenance: Optional[str] = Field(None, max_length=32)
    quality: Optional[str] = Field(None, max_length=64)
    sampling: Optional[str] = Field(None, max_length=32)
    drop_reason: Optional[str] = Field(None, max_length=128, alias="dropReason")

    @model_validator(mode="before")
    @classmethod
    def _clamp_oversized_strings(cls, data: Any) -> Any:
        """Tronca i campi stringa oltre il limite dichiarato invece di
        rifiutare l'evento.

        Perché: con la validazione stretta bastava UNA command line lunga —
        un processo che si rilancia con un JSON di 12 KB in argv, esattamente
        ciò che faceva il vecchio agente con curl — per far fallire con 422
        l'INTERO batch. L'outbox dell'agente rigioca il batch, quindi falliva
        per sempre: la telemetria di quell'endpoint non arrivava più al brain,
        nessun processo, nessun alert, in silenzio.

        La redazione a valle (`redact_text`) tronca già a 4096, ma gira DOPO
        la validazione: non proteggeva nulla. Qui si applica prima, ai limiti
        dichiarati dai campi stessi (quindi anche ai campi futuri, senza
        doverli elencare) e lo si dichiara in `quality`, stessa convenzione di
        'degraded:etw-disabled'. La telemetria non si butta: si tronca, e la
        perdita è visibile.

        Nello stesso passaggio si tolgono i caratteri di controllo non
        memorizzabili (NUL): PostgreSQL non può contenere 0x00 in una colonna
        text, quindi un evento con un NUL non era "sporco", era proprio non
        scrivibile. Essendo `EventSchema` il punto d'ingresso di TUTTI i
        percorsi (telemetria, parser SIEM, consumer Redis), filtrare qui copre
        anche le sorgenti che non passano da `sanitize_event`.
        """
        if not isinstance(data, dict):
            return data

        # Limite per ciascun campo, indicizzato sia col nome sia con l'alias
        # accettato dall'agente (camelCase), calcolato una volta per classe.
        limits = _schema_string_limits(cls)

        clean = dict(data)
        truncated: list[str] = []
        stripped = False
        for key, value in data.items():
            # 0) Liste oltre il limite dichiarato (processes, loaded_modules,
            #    anomalies): si troncano come le stringhe. Prima il limite
            #    scattava in validazione e un sensore che riportava 600 processi
            #    riceveva 422: l'evento intero era perso, non solo l'eccesso.
            if isinstance(value, list):
                entry = limits.get(key)
                if entry is not None and len(value) > entry[1]:
                    clean[key] = value[: entry[1]]
                    if entry[0] != "quality":
                        truncated.append(entry[0])
                continue
            # 1) Caratteri di controllo non memorizzabili (NUL): si tolgono su
            #    OGNI stringa di primo livello, anche su un campo senza
            #    max_length, perché il problema non è la lunghezza ma il byte.
            #    Senza questo, un NUL in un nome processo arrivava fino alla
            #    INSERT e PostgreSQL la rifiutava — e quel fallimento, lungo il
            #    percorso dell'ingestion, diventava un 500.
            if isinstance(value, str):
                cleaned = strip_control_chars(value)
                if cleaned != value:
                    clean[key] = value = cleaned
                    stripped = True
            # 2) Troncamento ai limiti dichiarati dai campi stessi.
            entry = limits.get(key)
            if entry is None or not isinstance(value, str):
                continue
            field_name, max_len = entry
            if len(value) > max_len:
                clean[key] = value[:max_len]
                if field_name != "quality":
                    truncated.append(field_name)

        markers = [CONTROL_TAG] if stripped else []
        if truncated:
            markers.append(TRUNCATION_TAG + ":" + ",".join(sorted(set(truncated))))
        if markers:
            existing = clean.get("quality")
            merged = f"{existing};{';'.join(markers)}" if existing else ";".join(markers)
            clean["quality"] = merged[: limits["quality"][1]]

        return clean

class StatsResponse(BaseModel):
    total_alerts: int
    unresolved_alerts: int
    active_agents: int
    current_critical_alerts: int = 0
    current_high_alerts: int = 0
    current_medium_alerts: int = 0
    current_low_alerts: int = 0
    demo_agents: int = 0
    # Pipeline M1 Fase 2: duplicati scartati e gap di sequenza (perdite misurate).
    events_duplicated: int = 0
    events_seq_gaps: int = 0
    events_seq_gap_events: int = 0
    # Flotta M7 Fase 8: salute sensori (additivi).
    isolated_agents: int = 0
    stale_agents: int = 0
    offline_agents: int = 0
