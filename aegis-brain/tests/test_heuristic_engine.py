import pytest
from app.api.schemas.common import EventSchema
from app.rules.heuristic_engine import HeuristicEngine
from datetime import datetime

@pytest.fixture
def engine():
    return HeuristicEngine()

@pytest.mark.asyncio
async def test_rule_known_attack_tool(engine):
    event = EventSchema(
        agent_id="test-agent",
        pid=123,
        process_name="mimikatz.exe",
        os="Windows",
        event_type="PROCESS_CREATED",
        timestamp=datetime.now()
    )
    result = await engine.analyze(event)
    assert result.is_threat is True
    assert result.severity == "CRITICAL"
    assert "Known attack tool" in result.description

@pytest.mark.asyncio
async def test_rule_suspicious_path(engine):
    event = EventSchema(
        agentId="test-agent",
        pid=123,
        processName="legit.exe",
        processPath="C:\\Windows\\Temp\\legit.exe",
        os="Windows",
        eventType="PROCESS_CREATED",
        timestamp=datetime.now()
    )
    result = await engine.analyze(event)
    assert result.is_threat is True
    # Match solo sul path (S004): cap a MEDIUM senza conferme comportamentali.
    assert result.severity == "MEDIUM"
    assert "suspicious path" in result.description

@pytest.mark.asyncio
async def test_rule_double_extension(engine):
    event = EventSchema(
        agentId="test-agent",
        pid=123,
        processName="invoice.pdf.exe",
        os="Windows",
        eventType="PROCESS_CREATED",
        timestamp=datetime.now()
    )
    result = await engine.analyze(event)
    assert result.is_threat is True
    assert result.severity == "HIGH"
    assert "Double extension" in result.description

@pytest.mark.asyncio
async def test_benign_event(engine):
    event = EventSchema(
        agentId="test-agent",
        pid=123,
        processName="explorer.exe",
        processPath="C:\\Windows\\explorer.exe",
        os="Windows",
        eventType="PROCESS_CREATED",
        timestamp=datetime.now()
    )
    result = await engine.analyze(event)
    assert result.is_threat is False


@pytest.mark.asyncio
async def test_legacy_consumer_path_suppresses_signed_known_app_noise(engine):
    from datetime import timezone
    signed = EventSchema(
        agent_id="test-agent",
        pid=321,
        process_name="Code.exe",
        process_path=r"C:\Users\vic\Downloads\VSCode\Code.exe",
        signature="authenticode-trusted",
        publisher="Microsoft Corporation",
        parent_process_name="explorer.exe",
        user="vic",
        os="Windows",
        event_type="PROCESS_CREATED",
        timestamp=datetime.now(timezone.utc),
    )
    result = await engine.analyze(signed)
    assert result.is_threat is False

    unsigned = EventSchema(
        agent_id="test-agent",
        pid=322,
        process_name="legit.exe",
        process_path=r"C:\Users\vic\Downloads\legit.exe",
        signature="unsigned:0x800b0100",
        parent_process_name="explorer.exe",
        user="vic",
        os="Windows",
        event_type="PROCESS_CREATED",
        timestamp=datetime.now(timezone.utc),
    )
    result_unsigned = await engine.analyze(unsigned)
    assert result_unsigned.is_threat is True
