"""Static contracts for the agent packaging helpers (sensor lane).

These checks do not install a package or touch a host. They lock the helper
names/paths expected by the packaging-ci lane and the conditional runtime
dependency rule for the optional eBPF collector.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_agent_deb_control_declares_collector_runtime_deps() -> None:
    control = _text("aegis-agent/packaging/linux/DEBIAN/control")
    depends = next(
        line for line in control.splitlines() if line.startswith("Depends:")
    )
    deps = {part.strip() for part in depends.split(":", 1)[1].split(",")}
    assert deps == {"ca-certificates", "libbpf1", "libelf1", "zlib1g"}


def test_build_deb_conditional_deps_and_control_normalization() -> None:
    script = _text("scripts/build-deb.sh")
    assert 'DEPENDS="ca-certificates"' in script
    assert 'DEPENDS="$DEPENDS, libbpf1, libelf1, zlib1g"' in script
    assert 'if [ -f "$STAGE/usr/local/lib/aegis-agent/aegis-collector" ]; then' in script
    assert 'sed -i \'s/\\r$//\' "$STAGE/DEBIAN/control"' in script
    # The default helper paths must match the packaging-ci artifact layout.
    assert "aegis-ebpf/aegis-collector" in script
    assert "aegis-ebpf/aegis_exec.bpf.o" in script


def test_build_msi_writes_lf_sidecars_and_accepts_etw_helper() -> None:
    text = _text("scripts/build-msi.ps1")
    assert 'Set-Content -LiteralPath "${msi}.sha256"' not in text
    assert '[System.IO.File]::WriteAllText("${msi}.sha256"' in text
    assert '[System.IO.File]::WriteAllText("${msi}.signing.json"' in text
    assert '-replace "`r`n", "`n"' in text
    assert "[string]$EtwSource" in text
    assert "aegis-ebpf\\aegis-etw.exe" in text
    wxs = _text("aegis-agent/packaging/windows/aegis-agent.wxs")
    assert "<?ifdef EtwSource?>" in wxs
    assert "$(var.EtwSource)" in wxs
    assert 'Directory Id="INSTALLFOLDER" Name="Aegis"' in wxs


def test_packaging_ci_contract_test_expected_values_are_satisfied_locally() -> None:
    # Mirror the static expectations of feat/packaging-ci's contract so a merge
    # conflict in build-deb.sh/control does not silently drop compatibility.
    control = _text("aegis-agent/packaging/linux/DEBIAN/control")
    depends = next(
        line for line in control.splitlines() if line.startswith("Depends:")
    )
    assert {part.strip() for part in depends.split(":", 1)[1].split(",")} == {
        "ca-certificates",
        "libbpf1",
        "libelf1",
        "zlib1g",
    }
    build = _text("scripts/build-deb.sh")
    assert 'sed -i \'s/\\r$//\' "$STAGE/DEBIAN/control"' in build
    msi = _text("scripts/build-msi.ps1")
    assert '[System.IO.File]::WriteAllText("${msi}.sha256"' in msi
    assert "`n" in msi
