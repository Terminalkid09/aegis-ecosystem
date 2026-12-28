"""Contesto di sviluppo: rumore dell'IDE ridotto senza perdere gli attacchi.

Il falso positivo reale: VS Code (Code.exe) esegue il comando dell'utente nel
terminale integrato (cmd.exe /c npm test) e la telemetria ETW non porta la
firma per cmd.exe, quindi ogni suppressione basata sulla firma restava spenta.
La regola nuova richiede padre noto, figlio di sistema (o firmato) e nessun
marcatore di abuso: questi test fissano i tre confini.
"""
from datetime import datetime, timezone


def _event(**kw):
    base = {
        "agent_id": "00000000-0000-0000-0000-000000000001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "PROCESS_CREATED",
        "pid": 5150,
        "parent_process_name": "Code.exe",
        "process_name": "cmd.exe",
        "process_path": "C:\\Windows\\System32\\cmd.exe",
        "command_line": "cmd.exe /c npm test",
        "user": "dev",
    }
    base.update(kw)
    return base


def test_dev_host_benign_shell_is_not_an_alert():
    from app.services.execution_trust import should_skip_dev_host_activity

    ev = _event()
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is True
    assert should_skip_dev_host_activity("AEGIS-S012", ev) is True


def test_dev_host_signed_shell_without_path_is_also_covered():
    from app.services.execution_trust import should_skip_dev_host_activity

    ev = _event(process_path=None, signature="authenticode-trusted")
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is True


def test_dev_host_noprofile_shell_is_not_abuse():
    from app.services.execution_trust import has_abuse_marker, should_skip_dev_host_activity

    ev = _event(
        process_name="powershell.exe",
        process_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -NoProfile -Command npm test",
    )
    assert has_abuse_marker(ev) is False
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is True


def test_dev_host_encoded_payload_still_alerts():
    """Stesso padre, ma payload encoded: S007 non e' mai declassabile."""
    from app.services.execution_trust import (
        has_abuse_marker,
        should_skip_dev_host_activity,
    )

    ev = _event(
        process_name="powershell.exe",
        process_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        command_line="powershell.exe -nop -enc SQBFAFgA",
    )
    assert has_abuse_marker(ev) is True
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is False
    assert should_skip_dev_host_activity("AEGIS-S007", ev) is False


def test_dev_host_context_needs_a_system_child():
    """Un eseguibile qualunque in Downloads non eredita il contesto."""
    from app.services.execution_trust import should_skip_dev_host_activity

    ev = _event(
        process_name="updater.exe",
        process_path="C:\\Users\\dev\\Downloads\\updater.exe",
        signature="unsigned:0x800b0100",
    )
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is False


def test_unknown_parent_keeps_the_detection():
    from app.services.execution_trust import should_skip_dev_host_activity

    ev = _event(parent_process_name="totally-unknown.exe")
    assert should_skip_dev_host_activity("AEGIS-S009", ev) is False


def test_agent_authenticode_powershell_helper_is_not_an_alert():
    from app.services.execution_trust import should_skip_agent_helper

    ev = _event(
        parent_process_name="aegis-agent.exe",
        process_name="powershell.exe",
        process_path=None,
        command_line=None,
        user=None,
        signature="unknown",
    )
    assert should_skip_agent_helper("AEGIS-S009", ev) is True
    assert should_skip_agent_helper("AEGIS-S007", ev) is False


def test_agent_helper_with_encoded_payload_still_alerts():
    from app.services.execution_trust import should_skip_agent_helper

    ev = _event(
        parent_process_name="aegis-agent.exe",
        process_name="powershell.exe",
        command_line="powershell.exe -nop -enc SQBFAFgA",
    )
    assert should_skip_agent_helper("AEGIS-S009", ev) is False


def test_agent_helper_requires_agent_parent():
    from app.services.execution_trust import should_skip_agent_helper

    ev = _event(
        parent_process_name="explorer.exe",
        process_name="powershell.exe",
        process_path=None,
        command_line=None,
    )
    assert should_skip_agent_helper("AEGIS-S009", ev) is False


def test_behavioral_tag_from_dev_host_is_noise_but_encoded_is_not():
    from app.services.execution_trust import should_skip_behavioral_tag

    benign = _event()
    encoded = _event(command_line="powershell -enc SQBFAFgA")
    assert should_skip_behavioral_tag("SUSPICIOUS_POWERSHELL_ARGS", benign) is True
    assert should_skip_behavioral_tag("SUSPICIOUS_POWERSHELL_ARGS", encoded) is False
    # Un tag che descrive un fatto diverso non viene toccato.
    assert should_skip_behavioral_tag("OFFICE_SPAWNED_SHELL", benign) is False
