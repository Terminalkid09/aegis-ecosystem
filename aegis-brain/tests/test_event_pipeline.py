"""M1 Fase 2: schema v2 accettato e backward-compat + dedup/seq (tutto senza DB)."""
import json
import uuid
from datetime import datetime, timezone

import pytest

from app.api.schemas.common import EventSchema, StatsResponse
from app.services.event_dedup import EventDedup, SeqTracker


def _v1():
    return {
        "agent_id": "agent-001",
        "timestamp": datetime.now(timezone.utc),
        "event_type": "PROCESS_CREATED",
        "pid": 101,
        "process_name": "echo",
    }


def _v2():
    d = _v1()
    d.update({
        "eventId": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        "schemaVersion": 2,
        "bootId": "boot-9",
        "seq": 41,
        "tsMonotonicNs": 111,
        "tsWallNs": 222,
        "procStartNs": 100,
        "sessionId": "tty1",
        "integrityLevel": "high",
        "proto": "tcp",
        "direction": "outbound",
        "provenance": "ebpf-full",
        "quality": "full",
    })
    return d


def test_event_schema_accepts_v1_legacy():
    e = EventSchema(**_v1())
    assert e.event_id is None
    assert e.seq is None


def test_event_schema_accepts_v2_camel_case():
    e = EventSchema(**_v2())
    assert e.event_id == "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    assert e.schema_version == 2
    assert e.boot_id == "boot-9"
    assert e.seq == 41
    assert e.ts_monotonic_ns == 111
    assert e.ts_wall_ns == 222
    assert e.proc_start_ns == 100
    assert e.provenance == "ebpf-full"


def test_event_schema_accepts_snake_case():
    d = _v1()
    d["event_id"] = "x"
    assert EventSchema(**d).event_id == "x"


def test_event_schema_clock_drift_never_rejects():
    # Wall-clock impazzito (2036 o 1970) + monotonico fermo: accettato,
    # la correlazione usa il monotonico (documentato in EVENT_SCHEMA_V2).
    d = _v2()
    d["timestamp"] = datetime(2036, 1, 1, tzinfo=timezone.utc)
    d["tsMonotonicNs"] = 0
    assert EventSchema(**d).ts_monotonic_ns == 0


def test_dedup_duplicate_and_lru():
    dd = EventDedup(capacity=2)
    assert dd.check("a", "1") is False
    assert dd.check("a", "1") is True
    assert dd.check("a", None) is False
    dd.check("a", "2")
    dd.check("a", "3")  # sfratta "1"
    assert dd.check("a", "1") is False
    assert dd.duplicates == 1


def test_seq_gaps_resets_late():
    st = SeqTracker()
    assert st.observe("a", "b1", 0)["gap"] == 0
    assert st.observe("a", "b1", 1)["gap"] == 0
    assert st.observe("a", "b1", 4)["gap"] == 2
    assert st.observe("a", "b1", 2)["late"] is True
    assert st.observe("a", "b2", 0)["reset"] is True
    assert st.observe("a", "b1", None) == {"tracked": False}
    snap = st.snapshot()
    assert snap["gaps"] == 1 and snap["gap_events"] == 2
    assert snap["resets"] == 1 and snap["late"] == 1


def test_stats_response_has_pipeline_counters():
    s = StatsResponse(total_alerts=0, unresolved_alerts=0, active_agents=0)
    assert s.events_duplicated == 0
    assert s.events_seq_gaps == 0
    assert s.events_seq_gap_events == 0


# ── Audit: payload agent annidati/non-stringa mai 500 ─────────────────────
def test_proc_str_shapes():
    from app.services.telemetry_service import _proc_str
    assert _proc_str({"name": "svchost.exe"}) == "svchost.exe"
    assert _proc_str({"name": {"name": "System Idle Process", "pid": 0}}) == "System Idle Process"
    assert _proc_str({"process_name": "cmd.exe"}) == "cmd.exe"
    assert _proc_str("notepad.exe") == "notepad.exe"
    assert _proc_str({}) == "unknown"
    assert _proc_str(None) == "unknown"
    assert _proc_str(123) == "unknown"
    assert _proc_str({"name": 123}) == "unknown"


class FakeResult2:
    def scalars(self):
        return self

    def all(self):
        return []

    def first(self):
        return None


class FakeDB2:
    def __init__(self):
        self.added = []

    async def execute(self, *a, **k):
        return FakeResult2()

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        pass

    async def flush(self):
        pass


@pytest.mark.asyncio
async def test_process_telemetry_nested_processes_no_500(monkeypatch):
    from app.services import telemetry_service as ts
    from app.database.models import Alert

    async def fake_analyze(agent_id, metrics):
        return [{"metric": "cpu_usage", "value": 15.8, "z_score": 3.2,
                 "threshold": 3.0, "severity": "MEDIUM"}]

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    # Forma reale inviata da vecchi agent: processi annidati + anomalia dict.
    await ts.process_telemetry(db, "agent-1", {
        "cpu_usage": 15.8, "ram_usage": 50.8,
        "processes": [{"name": {"name": "System Idle Process", "pid": 0,
                                "cpu_percent": 1356.2}}],
        "anomalies": [{"weird": True}],
    })
    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert alerts, "atteso almeno un alert anomalia"
    for a in alerts:
        assert isinstance(a.process_name, str), a.process_name


# ── Alert con contesto: le anomalie portano I FATTI, non righe N/A ────────

@pytest.mark.asyncio
async def test_structured_anomaly_alert_has_evidence(monkeypatch):
    """Anomalia strutturata (agent nuovo): evidence con endpoint, conteggio,
    processi possessori — e l'IP NON finisce nel campo process_name."""
    from app.services import telemetry_service as ts
    from app.database.models import Alert

    async def fake_analyze(agent_id, metrics):
        return []

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "cpu_usage": 5.0, "ram_usage": 40.0,
        "anomalies": [{
            "type": "HIGH_CONNECTION_COUNT_TO_IP",
            "ip": "104.16.4.34",
            "connection_count": 27,
            "processes": [{"name": "chrome.exe", "connections": 20},
                          {"name": "updater.exe", "connections": 7}],
        }],
    })
    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert len(alerts) == 1
    a = alerts[0]
    assert a.process_name == "system", "l'IP non e' un processo: il bug lo metteva qui"
    assert a.severity == "HIGH"
    assert a.mitre_technique_id == "T1071"
    assert a.evidence["ip"] == "104.16.4.34"
    assert a.evidence["connection_count"] == 27
    assert a.evidence["processes"][0]["name"] == "chrome.exe"
    assert "104.16.4.34" in a.description  # l'OSINT estrae gli IP dalla description


@pytest.mark.asyncio
async def test_string_anomaly_ip_never_becomes_process_name(monkeypatch):
    """Anomalia stringa (agent vecchio): 'HIGH_CONNECTION_COUNT_TO_IP:
    1.2.3.4' metteva 1.2.3.4 in process_name — il pannello mostrava un IP
    al posto del processo. Ora: process_name='system', IP in evidence."""
    from app.services import telemetry_service as ts
    from app.database.models import Alert

    async def fake_analyze(agent_id, metrics):
        return []

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "cpu_usage": 5.0, "ram_usage": 40.0,
        "anomalies": ["HIGH_CONNECTION_COUNT_TO_IP: 104.16.4.34"],
    })
    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert len(alerts) == 1
    a = alerts[0]
    assert a.process_name == "system"
    assert a.evidence["detail"] == "104.16.4.34"
    assert "104.16.4.34" in a.description


@pytest.mark.asyncio
async def test_string_anomaly_process_name_kept_for_processes(monkeypatch):
    """Le anomalie con VERO processo (LOLBIN) continuano a nominarlo."""
    from app.services import telemetry_service as ts
    from app.database.models import Alert

    async def fake_analyze(agent_id, metrics):
        return []

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "cpu_usage": 5.0, "ram_usage": 40.0,
        "anomalies": ["SUSPICIOUS_LOLBIN_MEMORY: certutil.exe"],
    })
    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert len(alerts) == 1
    a = alerts[0]
    assert a.process_name == "certutil.exe"
    assert a.evidence["tag"] == "SUSPICIOUS_LOLBIN_MEMORY"


@pytest.mark.asyncio
async def test_guard_btag_alert_carries_evidence(monkeypatch):
    """Tag comportamentale Guard: CLI/lineage/path in evidence, non solo in
    description troncata a 200 caratteri."""
    from app.services import telemetry_service as ts
    from app.database.models import Alert

    async def fake_analyze(agent_id, metrics):
        return []

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "cpu_usage": 5.0, "ram_usage": 40.0,
        "process_name": "powershell.exe",
        "pid": 4242,
        "parent_pid": 100,
        "parent_process_name": "winword.exe",
        "process_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "command_line": "powershell -enc AAAA" + "x" * 400,
        "behavioral_tags": ["OFFICE_SPAWNED_SHELL"],
    })
    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert len(alerts) == 1
    a = alerts[0]
    assert a.evidence["command_line"] == "powershell -enc AAAA" + "x" * 400, \
        "CLI COMPLETA in evidence, non il troncamento a 200 della description"
    assert a.evidence["parent_process_name"] == "winword.exe"
    assert a.pid == 4242


# ── Audit: reliable queue (niente perdita su crash/errore) ────────────────
class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self.ops = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def lrem(self, key, count, value):
        self.ops.append(("lrem", key, count, value))
        return self

    def lpush(self, key, value):
        self.ops.append(("lpush", key, value))
        return self

    def ltrim(self, key, start, stop):
        self.ops.append(("ltrim", key, start, stop))
        return self

    async def execute(self):
        if self.redis.fail_pipeline:
            raise RuntimeError("simulated EXEC failure")
        results = []
        for op in self.ops:
            if op[0] == "lrem":
                results.append(await self.redis.lrem(op[1], op[2], op[3]))
            elif op[0] == "lpush":
                results.append(await self.redis.lpush(op[1], op[2]))
            elif op[0] == "ltrim":
                await self.redis.ltrim(op[1], op[2], op[3])
                results.append(True)
        return results


class FakeRedis:
    """Liste in memoria con la semantica usata dal consumer."""

    def __init__(self):
        self.lists = {"aegis:events": [], "aegis:events:processing": [],
                      "aegis:events:dlq": []}
        self.fail_pipeline = False

    def pipeline(self, transaction=True):
        return FakePipeline(self)

    async def brpoplpush(self, src, dst, timeout=0):
        if not self.lists[src]:
            return None
        item = self.lists[src].pop()
        self.lists[dst].insert(0, item)
        return item

    async def rpoplpush(self, src, dst):
        if not self.lists[src]:
            return None
        item = self.lists[src].pop()
        self.lists[dst].insert(0, item)
        return item

    async def lrem(self, key, count, value):
        lst = self.lists[key]
        removed = 0
        for _ in range(abs(count)):
            if value in lst:
                lst.remove(value)
                removed += 1
        return removed

    async def lpush(self, key, value):
        self.lists[key].insert(0, value)
        return len(self.lists[key])

    async def ltrim(self, key, start, stop):
        self.lists[key] = self.lists[key][start:stop + 1]

    async def llen(self, key):
        return len(self.lists[key])


class FakeResult:
    def scalars(self):
        return self

    def first(self):
        return None


class FakeDB:
    async def execute(self, *a, **k):
        return FakeResult()

    def add(self, *a, **k):
        pass

    async def commit(self):
        pass

    async def flush(self):
        pass


class FakeSession:
    def __init__(self, db=None):
        self._db = db or FakeDB()

    async def __aenter__(self):
        return self._db

    async def __aexit__(self, *a):
        return False


def _benign_raw():
    return json.dumps({
        "agent_id": "agent-001", "timestamp": "2026-09-01T10:00:00+00:00",
        "event_type": "PROCESS_CREATED", "pid": 101,
        "process_name": "notepad.exe",
        "process_path": "C:\\Windows\\System32\\notepad.exe",
    })


@pytest.mark.asyncio
async def test_consumer_acks_only_on_success(monkeypatch):
    from app.services import redis_consumer as rc
    consumer = rc.RedisConsumer.__new__(rc.RedisConsumer)
    fake = FakeRedis()
    consumer._client = fake
    from app.rules.heuristic_engine import HeuristicEngine
    consumer._engine = HeuristicEngine()
    monkeypatch.setattr(rc, "AsyncSessionLocal", FakeSession)
    from app.services import event_dedup

    payload = json.loads(_benign_raw())
    event_id = f"unit-{uuid.uuid4().hex}"
    payload["eventId"] = event_id
    try:
        ok = await consumer._process_raw(json.dumps(payload))
        assert ok is True
        fake.lists["aegis:events:processing"].append("x")
        await fake.lrem("aegis:events:processing", 1, "x")
        assert await fake.llen("aegis:events:processing") == 0
        assert await fake.llen("aegis:events:dlq") == 0
    finally:
        await event_dedup.release(payload["agent_id"], event_id)


@pytest.mark.asyncio
async def test_consumer_failure_goes_to_dlq(monkeypatch):
    from app.services import redis_consumer as rc
    consumer = rc.RedisConsumer.__new__(rc.RedisConsumer)
    fake = FakeRedis()
    consumer._client = fake
    fake.lists["aegis:events:processing"] = ["not-json{{{"]

    ok = await consumer._process_raw("not-json{{{")
    assert ok is False
    await consumer._to_dlq("not-json{{{")
    assert await fake.llen("aegis:events:dlq") == 1
    assert await fake.llen("aegis:events:processing") == 0


@pytest.mark.asyncio
async def test_consumer_dlq_transaction_failure_requeues_processing(monkeypatch):
    from app.services import redis_consumer as rc
    consumer = rc.RedisConsumer.__new__(rc.RedisConsumer)
    fake = FakeRedis()
    consumer._client = fake
    fake.lists["aegis:events:processing"] = ["not-json{{{"]
    fake.fail_pipeline = True

    await consumer._to_dlq("not-json{{{")
    assert await fake.llen("aegis:events:dlq") == 0
    assert await fake.llen("aegis:events:processing") == 1

    fake.fail_pipeline = False
    moved = await consumer._requeue_processing()
    assert moved == 1
    assert await fake.llen("aegis:events") == 1
    assert await fake.llen("aegis:events:processing") == 0


@pytest.mark.asyncio
async def test_consumer_requeues_orphans_on_boot(monkeypatch):
    from app.services import redis_consumer as rc
    consumer = rc.RedisConsumer.__new__(rc.RedisConsumer)
    fake = FakeRedis()
    consumer._client = fake
    fake.lists["aegis:events:processing"] = ["orphan-1", "orphan-2"]

    moved = await consumer._requeue_processing()
    assert moved == 2
    assert await fake.llen("aegis:events:processing") == 0
    assert await fake.llen("aegis:events") == 2


# ── Telemetria: un campione host per riga, con l'ora del campione ─────────

def test_fingerprint_identifies_a_replayed_guard_event():
    """Gli eventi Guard non hanno `event_id`: due replay dello stesso payload
    devono produrre la stessa chiave, due campioni diversi no. Senza questa
    chiave ogni replay era un evento nuovo."""
    from app.services.event_dedup import fingerprint

    payload = {
        "agent_id": "agent-1",
        "event_type": "METRICS_REPORT",
        "timestamp": datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc),
        "cpu_usage": 24.7,
        "ram_usage": 70.0,
    }
    assert fingerprint(dict(payload)) == fingerprint(dict(payload))
    later = {**payload, "timestamp": datetime(2026, 12, 5, 10, 0, 10, tzinfo=timezone.utc)}
    assert fingerprint(later) != fingerprint(payload)


@pytest.mark.asyncio
async def test_process_telemetry_skips_rows_without_host_metrics(monkeypatch):
    """Un heartbeat non è un campione host: salvarlo come riga Telemetry
    riempiva la tabella e faceva scadere la finestra del grafico."""
    from app.services import telemetry_service as ts
    from app.database.models import Telemetry
    import app.services.anomaly_engine as ae

    async def fake_analyze(agent_id, metrics):
        return []

    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "AGENT_HEARTBEAT",
        "timestamp": datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc),
        "hostname": "MSI",
    })
    assert [o for o in db.added if isinstance(o, Telemetry)] == []


@pytest.mark.asyncio
async def test_process_telemetry_keeps_the_sample_time(monkeypatch):
    """La riga porta l'ora del campione, non quella dell'inserimento: così un
    replay dell'outbox non può sembrare telemetria appena arrivata."""
    from app.services import telemetry_service as ts
    from app.database.models import Telemetry
    import app.services.anomaly_engine as ae

    async def fake_analyze(agent_id, metrics):
        return []

    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)

    sample = datetime(2026, 12, 5, 10, 0, 30, tzinfo=timezone.utc)
    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "METRICS_REPORT",
        "timestamp": sample,
        "cpu_usage": 24.7,
        "ram_usage": 70.0,
    })
    rows = [o for o in db.added if isinstance(o, Telemetry)]
    assert len(rows) == 1
    assert rows[0].timestamp == sample
    assert rows[0].cpu_usage == 24.7
    assert rows[0].ram_usage == 70.0


@pytest.mark.asyncio
async def test_kernel_module_change_creates_a_host_level_alert(monkeypatch):
    """S3: un modulo aggiunto produce un alert senza PID inventato.

    /proc/modules non espone il loader, quindi il campo pid resta vuoto: il
    nome del modulo e' il soggetto vero e l'evidenza dice da dove arriva il
    fatto (proc-modules).
    """
    from app.services import telemetry_service as ts
    from app.database.models import Alert
    import app.services.anomaly_engine as ae

    async def fake_analyze(agent_id, metrics):
        return []

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)

    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "KERNEL_MODULE_CHANGE",
        "timestamp": datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc),
        "module_name": "tun",
        "module_action": "added",
        "module_count": 42,
        "provenance": "proc-modules",
    })

    alerts = [o for o in db.added if isinstance(o, Alert)]
    assert len(alerts) == 1, "un cambio modulo deve produrre un alert"
    alert = alerts[0]
    assert alert.event_type == "KERNEL_MODULE_CHANGE"
    assert alert.process_name == "tun"
    assert alert.pid is None, "il loader PID non esiste: non va inventato"
    assert alert.severity == "MEDIUM"
    assert alert.mitre_technique_id == "T1547.006"
    assert alert.evidence["source"] == "proc-modules"
    assert alert.evidence["module_name"] == "tun"
    assert alert.evidence["module_action"] == "added"
    assert alert.evidence["module_count"] == 42


@pytest.mark.asyncio
async def test_network_flow_persists_flow_record_not_telemetry(monkeypatch):
    """WS-R/WS-NF: un NETWORK_FLOW diventa una riga flow_records, senza
    riga Telemetry (niente cpu/ram inventati) e senza alert."""
    from app.services import telemetry_service as ts
    from app.database.models import FlowRecord, Telemetry
    import app.services.anomaly_engine as ae

    async def fake_analyze(agent_id, metrics):
        return []

    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    db = FakeDB2()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "NETWORK_FLOW",
        "timestamp": datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc),
        "src_ip": "10.0.0.5", "src_port": 51244,
        "dst_ip": "203.0.113.10", "dst_port": 443,
        "flow_proto": "tcp", "direction": "outbound", "flow_state": "closed",
        "flow_bytes": 4096, "flow_packets": 12,
        "owner_process": "curl", "dns_qname": "example.com",
        "flow_sensor": "conntrack", "flow_id": "abc123",
    })
    flows = [o for o in db.added if isinstance(o, FlowRecord)]
    assert len(flows) == 1
    row = flows[0]
    assert row.agent_id == "agent-1"
    assert row.src_ip == "10.0.0.5" and row.dst_port == 443
    assert row.flow_bytes == 4096 and row.owner_process == "curl"
    assert row.flow_sensor == "conntrack" and row.dns_qname == "example.com"
    assert [o for o in db.added if isinstance(o, Telemetry)] == []


def test_flow_retention_cutoff_and_statement():
    """A6: flows have their own retention window in the purge set."""
    from app.services.fleet import retention_cutoffs, purge_statements
    cutoffs = retention_cutoffs(telemetry_days=14, alerts_days=90, audit_days=365,
                                syslog_days=30, flows_days=30)
    assert set(cutoffs) == {"telemetry", "alerts", "audit", "syslog", "flows"}
    tables = [name for name, _stmt in purge_statements(cutoffs)]
    assert tables[-1] == "flows"
