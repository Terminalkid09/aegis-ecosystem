"""Static contracts for the packaging/CI integration lane (SK-14 + helpers)."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _yaml(relative: str):
    import yaml

    return yaml.safe_load(_text(relative))


def test_kraken_packaged_compose_passes_documented_s3_env() -> None:
    compose = _yaml("packaging/server/kraken/docker-compose.yml")
    env = compose["services"]["aegis-kraken"]["environment"]
    expected = {
        "OBJECT_STORE_BACKEND": "${KRAKEN_OBJECT_STORE_BACKEND:-local}",
        "OBJECT_STORE_S3_BUCKET": "${KRAKEN_OBJECT_STORE_S3_BUCKET:-}",
        "OBJECT_STORE_S3_PREFIX": "${KRAKEN_OBJECT_STORE_S3_PREFIX:-kraken-samples}",
        "OBJECT_STORE_S3_ENDPOINT": "${KRAKEN_OBJECT_STORE_S3_ENDPOINT:-}",
        "OBJECT_STORE_S3_ACCESS_KEY": "${KRAKEN_OBJECT_STORE_S3_ACCESS_KEY:-}",
        "OBJECT_STORE_S3_SECRET_KEY": "${KRAKEN_OBJECT_STORE_S3_SECRET_KEY:-}",
        "OBJECT_STORE_S3_REGION": "${KRAKEN_OBJECT_STORE_S3_REGION:-}",
        "OBJECT_STORE_S3_USE_SSL": "${KRAKEN_OBJECT_STORE_S3_USE_SSL:-true}",
    }
    for key, value in expected.items():
        assert env[key] == value, key

    documented = set(
        re.findall(r"^(OBJECT_STORE_S3_[A-Z_]+)=", _text("services/kraken/.env.example"), re.M)
    )
    assert documented
    mapped = {key for key in env if key.startswith("OBJECT_STORE_S3_")}
    assert documented == mapped
    assert env["OBJECT_STORE_S3_USE_SSL"] == "${KRAKEN_OBJECT_STORE_S3_USE_SSL:-true}"
    assert "AKIA" not in str(env)
    assert "KRAKEN_OBJECT_STORE_S3_SECRET_KEY" in env["OBJECT_STORE_S3_SECRET_KEY"]

    env_script = _text("packaging/server/kraken/kraken-env.sh")
    for key in expected:
        if key.startswith("OBJECT_STORE_S3_"):
            host_key = "KRAKEN_" + key
            assert f"{host_key}=" in env_script, host_key
    readme = _text("packaging/server/kraken/README.md")
    for key in expected:
        if key.startswith("OBJECT_STORE_S3_"):
            assert f"KRAKEN_{key}" in readme


def test_kraken_packaged_rdp_drops_capabilities_with_minimal_allowlist() -> None:
    compose = _yaml("packaging/server/kraken/docker-compose.yml")
    rdp = compose["services"]["aegis-kraken-rdp"]
    assert rdp["cap_drop"] == ["ALL"]
    assert set(rdp["cap_add"]) == {
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "KILL",
        "SETGID",
        "SETUID",
    }
    assert "no-new-privileges:true" in rdp["security_opt"]
    assert "privileged" not in rdp
    forbidden = {
        "ALL",
        "SYS_ADMIN",
        "SYS_MODULE",
        "SYS_PTRACE",
        "NET_ADMIN",
        "NET_RAW",
        "DAC_READ_SEARCH",
    }
    assert not (set(rdp["cap_add"]) & forbidden)


def test_packaging_workflow_builds_and_verifies_sensor_helpers() -> None:
    workflow = _yaml(".github/workflows/packaging.yml")
    jobs = workflow["jobs"]

    helpers = jobs["packaging_kernel_helpers"]
    assert helpers["runs-on"] == "ubuntu-latest"
    helper_runs = "\n".join(str(step.get("run", "")) for step in helpers["steps"])
    for token in (
        "make -C aegis-ebpf aegis-etw.exe",
        "requireAdministrator",
        "test -s aegis-ebpf/aegis-etw.exe",
        "build-in-docker.sh",
        "test -s aegis-ebpf/aegis_exec.bpf.o",
        "test -s aegis-ebpf/aegis-collector",
    ):
        assert token in helper_runs, token
    upload = next(
        step for step in helpers["steps"]
        if str(step.get("uses", "")).startswith("actions/upload-artifact")
    )
    assert upload["with"]["name"] == "aegis-kernel-helpers"
    for artifact in (
        "aegis-ebpf/aegis-etw.exe",
        "aegis-ebpf/aegis-collector",
        "aegis-ebpf/aegis_exec.bpf.o",
    ):
        assert artifact in upload["with"]["path"]

    for job_name in (
        "packaging_windows",
        "packaging_linux",
        "production_windows",
        "production_linux",
    ):
        job = jobs[job_name]
        assert "packaging_kernel_helpers" in job["needs"], job_name
        assert "version_guard" in job["needs"], job_name
        download = next(
            step for step in job["steps"]
            if step.get("name") == "Download kernel helpers"
        )
        assert download["with"]["name"] == "aegis-kernel-helpers"
        assert download["with"]["path"] == "aegis-ebpf"

    windows_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["packaging_windows"]["steps"]
    )
    assert "-EtwSource" in windows_runs
    assert "aegis-etw.exe helper is missing" in windows_runs
    win_install_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["packaging_windows_install"]["steps"]
    )
    assert 'Test-Path "C:\\Program Files\\Aegis\\aegis-etw.exe"' in win_install_runs
    assert "ETW helper was not installed" in win_install_runs
    assert "ETW helper survived uninstall" in win_install_runs

    production_windows_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["production_windows"]["steps"]
    )
    assert "-EtwSource" in production_windows_runs
    assert "aegis-etw.exe helper is missing" in production_windows_runs

    linux_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["packaging_linux"]["steps"]
    )
    assert "test -s aegis-ebpf/aegis-collector" in linux_runs
    assert "test -s aegis-ebpf/aegis_exec.bpf.o" in linux_runs
    assert "./usr/local/lib/aegis-agent/aegis-collector" in linux_runs
    assert "./usr/local/lib/aegis-agent/aegis_exec.bpf.o" in linux_runs
    assert "for dep in ca-certificates libbpf1 libelf1 zlib1g" in linux_runs
    linux_install_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["packaging_linux_install"]["steps"]
    )
    assert "sudo apt-get install -y libbpf1 libelf1 zlib1g" in linux_install_runs
    assert "test -x /usr/local/lib/aegis-agent/aegis-collector" in linux_install_runs
    assert "test -f /usr/local/lib/aegis-agent/aegis_exec.bpf.o" in linux_install_runs

    production_linux_runs = "\n".join(
        str(step.get("run", "")) for step in jobs["production_linux"]["steps"]
    )
    assert "test -s aegis-ebpf/aegis-collector" in production_linux_runs
    assert "test -s aegis-ebpf/aegis_exec.bpf.o" in production_linux_runs
    assert "./usr/local/lib/aegis-agent/aegis-collector" in production_linux_runs
    assert "for dep in ca-certificates libbpf1 libelf1 zlib1g" in production_linux_runs


def test_agent_deb_declares_helper_runtime_deps_and_strips_crlf() -> None:
    control = _text("aegis-agent/packaging/linux/DEBIAN/control")
    depends = next(line for line in control.splitlines() if line.startswith("Depends:"))
    deps = {part.strip() for part in depends.split(":", 1)[1].split(",")}
    assert deps == {"ca-certificates", "libbpf1", "libelf1", "zlib1g"}
    build = _text("scripts/build-deb.sh")
    assert "sed -i 's/\\r$//' \"$STAGE/DEBIAN/control\"" in build


def test_build_msi_writes_lf_sha256_sidecar() -> None:
    text = _text("scripts/build-msi.ps1")
    assert 'Set-Content -LiteralPath "${msi}.sha256"' not in text
    assert '[System.IO.File]::WriteAllText("${msi}.sha256"' in text
    assert "`n" in text


def test_ci_has_separate_frontend_chunk_budget_gate() -> None:
    workflow = _yaml(".github/workflows/ci.yml")
    job = workflow["jobs"]["frontend_bundle_budget"]
    assert job["runs-on"] == "ubuntu-latest"
    steps = job["steps"]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    assert "npm ci" in runs
    assert "npm run build" in runs
    assert (
        "python scripts/check_frontend_chunk_budget.py --dir frontend/dist/assets --limit-kib 250"
        in runs
    )
    for step in steps:
        uses = str(step.get("uses", ""))
        if uses:
            assert re.search(r"@[0-9a-f]{40}$", uses), uses


def test_chunk_budget_script_passes_and_fails_closed(tmp_path: Path) -> None:
    script = ROOT / "scripts" / "check_frontend_chunk_budget.py"
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "index-small.js").write_bytes(b"console.log('ok');" * 100)
    (assets / "style.css").write_text("body{color:red}", encoding="utf-8")
    (assets / "index-small.js.map").write_bytes(os.urandom(300_000))

    ok = subprocess.run(
        [sys.executable, str(script), "--dir", str(assets), "--limit-kib", "250"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert "PASS:" in ok.stdout
    assert "index-small.js.map" not in ok.stdout

    (assets / "huge.js").write_bytes(os.urandom(250 * 1024 + 64))
    too_big = subprocess.run(
        [sys.executable, str(script), "--dir", str(assets), "--limit-kib", "250"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert too_big.returncode == 1
    assert "FAIL:" in too_big.stderr
    assert "huge.js" in too_big.stderr

    empty = tmp_path / "empty"
    empty.mkdir()
    no_chunks = subprocess.run(
        [sys.executable, str(script), "--dir", str(empty)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_chunks.returncode == 2
    assert "no JS/CSS chunks" in no_chunks.stderr

    missing = subprocess.run(
        [sys.executable, str(script), "--dir", str(tmp_path / "missing")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode == 2
    assert "assets directory not found" in missing.stderr


def test_kraken_packaged_backup_service_has_s3_parity_and_shared_status() -> None:
    compose = _yaml("packaging/server/kraken/docker-compose.yml")
    services = compose["services"]
    api = services["aegis-kraken"]
    backup = services["aegis-kraken-backup"]

    expected = {
        "OBJECT_STORE_S3_BUCKET": "${KRAKEN_OBJECT_STORE_S3_BUCKET:-}",
        "OBJECT_STORE_S3_PREFIX": "${KRAKEN_OBJECT_STORE_S3_PREFIX:-kraken-samples}",
        "OBJECT_STORE_S3_ENDPOINT": "${KRAKEN_OBJECT_STORE_S3_ENDPOINT:-}",
        "OBJECT_STORE_S3_ACCESS_KEY": "${KRAKEN_OBJECT_STORE_S3_ACCESS_KEY:-}",
        "OBJECT_STORE_S3_SECRET_KEY": "${KRAKEN_OBJECT_STORE_S3_SECRET_KEY:-}",
        "OBJECT_STORE_S3_REGION": "${KRAKEN_OBJECT_STORE_S3_REGION:-}",
        "OBJECT_STORE_S3_USE_SSL": "${KRAKEN_OBJECT_STORE_S3_USE_SSL:-true}",
    }
    backup_env = backup["environment"]
    for key, value in expected.items():
        assert backup_env[key] == value, key
        assert api["environment"][key] == value, key
    assert backup_env["OBJECT_STORE_BACKEND"] == "${KRAKEN_OBJECT_STORE_BACKEND:-local}"
    assert backup_env["BACKUP_STATUS_FILE"] == "/backups/kraken_backup_status.json"
    assert backup_env["BACKUP_STATUS_FILE_MODE"] == "0640"
    assert backup_env["BACKUP_STATUS_GROUP_GID"] == "${AEGIS_KRAKEN_UID:-1000}"
    assert backup_env["BACKUP_PASSPHRASE_FILE"] == "/run/secrets/backup_passphrase"
    assert backup_env["BACKUP_RPO_SECONDS"] == "${KRAKEN_BACKUP_RPO_SECONDS:-86400}"
    assert backup_env["BACKUP_RETENTION_DAYS"] == "${KRAKEN_BACKUP_RETENTION_DAYS:-30}"
    assert "kraken_backup_data:/backups" in backup["volumes"]
    assert "kraken_data:/app/data:ro" in backup["volumes"]
    assert "./secrets/backup_passphrase:/run/secrets/backup_passphrase:ro" in backup["volumes"]
    assert api["environment"]["BACKUP_STATUS_FILE"] == "/backups/kraken_backup_status.json"
    assert api["environment"]["BACKUP_RPO_SECONDS"] == "${KRAKEN_BACKUP_RPO_SECONDS:-86400}"
    assert "kraken_backup_data:/backups:ro" in api["volumes"]
    assert "kraken_backup_data" in compose["volumes"]
    assert "aegis-kraken-backup" not in api["depends_on"]

    postinst = _text("packaging/server/kraken/postinst")
    assert "/opt/aegis/kraken/secrets/backup_passphrase" in postinst
    assert "chmod 0400 /opt/aegis/kraken/secrets/backup_passphrase" in postinst
    env_script = _text("packaging/server/kraken/kraken-env.sh")
    assert "KRAKEN_BACKUP_RETENTION_DAYS=30" in env_script
    assert "KRAKEN_BACKUP_RPO_SECONDS=86400" in env_script
    readme = _text("packaging/server/kraken/README.md")
    for token in (
        "aegis-kraken-backup",
        "backup_passphrase",
        "/backups/kraken_backup_status.json",
        "BACKUP_RPO_SECONDS",
    ):
        assert token in readme, token


def test_native_vm_compose_overlay_is_opt_in_and_least_privilege() -> None:
    base = _yaml("packaging/server/kraken/docker-compose.yml")
    dev_base = _yaml("services/kraken/docker-compose.yml")
    for compose in (base, dev_base):
        for service in compose["services"].values():
            assert "devices" not in service
            assert "/dev/kvm" not in str(service)

    for overlay_path, app_service, gate_service in (
        ("services/kraken/docker-compose.native-vm.yml", "kraken_app", "kraken_native_vm_gate"),
        ("packaging/server/kraken/docker-compose.native-vm.yml", "aegis-kraken", "aegis-kraken-native-vm-gate"),
    ):
        overlay = _yaml(overlay_path)
        app = overlay["services"][app_service]
        gate = overlay["services"][gate_service]
        assert any("/dev/kvm" in str(item) for item in app["devices"])
        assert any("KRAKEN_KVM_GID" in str(item) for item in app["group_add"])
        assert any(item.endswith(":/var/lib/kraken/native-vm-base:ro") for item in app["volumes"])
        assert "kraken_native_vm_work:/var/lib/kraken/native-vm" in app["volumes"]
        app_env = app["environment"]
        if isinstance(app_env, list):
            app_env = dict(str(item).split("=", 1) for item in app_env)
        assert (
            app_env["KRAKEN_NATIVE_VM_BASE_IMAGE"]
            == "/var/lib/kraken/native-vm-base/kraken-ubuntu-24.04-golden.qcow2"
        )
        assert gate["profiles"] == ["native-vm-gate"]
        assert any("/dev/kvm" in str(item) for item in gate["devices"])
        assert any(":/var/lib/kraken/native-vm-base:ro" in str(item) for item in gate["volumes"])
        assert gate["entrypoint"] == ["python"]
        assert "scripts/native_vm_provider_gate.py" in gate["command"]
        assert "privileged" not in str(overlay)
        assert "kraken_native_vm_work" in overlay["volumes"]

    deb_build = _text("scripts/build-server-deb.sh")
    assert "packaging/server/kraken/docker-compose.native-vm.yml" in deb_build
    msi_build = _text("scripts/build-server-msi.ps1")
    assert "docker-compose.native-vm.yml" in msi_build

    configure = _text("packaging/windows/server/configure-server.ps1")
    for token in (
        "KRAKEN_OBJECT_STORE_S3_BUCKET",
        "KRAKEN_OBJECT_STORE_S3_USE_SSL",
        "KRAKEN_BACKUP_RETENTION_DAYS",
        "KRAKEN_BACKUP_RPO_SECONDS",
        "backup_passphrase",
        "KRAKEN_NATIVE_VM_MAX_OVERLAY_MB",
        "KRAKEN_NATIVE_VM_SAMPLE_MAX_PIDS",
        "KRAKEN_NATIVE_VM_SAMPLE_MAX_FILE_MB",
    ):
        assert token in configure, token
