"""Static contracts for the complete Aegis/Kraken server packages.

These tests do not claim a package was started. They catch the packaging
mistakes that make a clean install fail: ambiguous names, a unit that silently
depends on a missing docker.service, a non-root helper, a missing Windows
edition, or an update that installs unverified bytes.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_package_scope_is_unambiguous() -> None:
    aegis = _text("packaging/server/aegis/control")
    kraken = _text("packaging/server/kraken/control")
    suite = _text("packaging/server/aegis-suite/control")

    assert aegis.startswith("Package: aegis\n")
    assert "dashboard" in aegis
    assert kraken.startswith("Package: kraken\n")
    assert "Description: Kraken" in kraken
    assert "Package: aegis-suite\n" in suite
    assert "Depends: aegis (= __VERSION__), kraken (= __VERSION__)" in suite
    assert "aegis-agent" not in suite.split("Depends:", 1)[1].split("\n", 1)[0]


def test_units_run_as_root_and_do_not_require_a_wsl_missing_docker_unit() -> None:
    for package, unit in (("aegis", "aegis"), ("kraken", "kraken")):
        text = _text(f"packaging/server/{package}/{unit}.service")
        assert "Wants=docker.service" in text
        assert "After=docker.service" in text
        assert "Requires=docker.service" not in text
        assert "User=root" in text
        assert "ExecStartPre=" in text
        assert "ExecStart=" in text
        assert "ExecStop=" in text
        assert "WantedBy=multi-user.target" in text


def test_postinst_enables_the_renamed_unit_and_protects_secrets() -> None:
    for package, unit in (("aegis", "aegis"), ("kraken", "kraken")):
        text = _text(f"packaging/server/{package}/postinst")
        assert f"systemctl enable {unit}.service" in text
        assert f"systemctl is-enabled --quiet {unit}.service" in text
        assert "AEGIS_PACKAGE_SKIP_START" in text
        assert "chmod 0600" in text
        assert "chown root:root" in text
        assert "docker info" in text
        assert "images.ok" in text


def test_suite_wires_shared_network_and_cross_stack_secrets() -> None:
    suite = _text("packaging/server/aegis-suite/wire.sh")
    postinst = _text("packaging/server/aegis-suite/postinst")
    root = _text("docker-compose.yml")
    kraken = _text("packaging/server/kraken/docker-compose.yml")

    assert "aegis_shared" in root
    assert "aegis_shared" in kraken
    assert "suite-wire.sh" in postinst
    assert "KRAKEN_SSO_SECRET" in suite
    assert "KRAKEN_INGEST_SECRET" in suite
    assert "KRAKEN_INGEST_URL http://aegis-brain:8000" in suite
    assert "KRAKEN_INGEST_KEY" in suite
    assert "KRAKEN_INGEST_KEY: ${KRAKEN_INGEST_KEY:-}" in root
    assert "KRAKEN_PUBLIC_BASE_PATH /kraken" in suite
    build = _text("scripts/build-server-deb.sh")
    assert "aegis-suite/postinst" in build
    assert "aegis-suite/wire.sh" in build
    assert "aegis-join.sh" in build
    assert "kraken-join.sh" in build
    for postinst in ("packaging/server/aegis/postinst", "packaging/server/kraken/postinst"):
        text = _text(postinst)
        assert "suite-wire.sh" in text
        assert "aegis-join.sh" in text
        assert "kraken-join.sh" in text
    readme = _text("packaging/server/README.md")
    assert "aegisctl join" in readme


def test_suite_shared_monitoring_stack_is_packaged_once() -> None:
    import yaml

    compose = yaml.safe_load(_text("packaging/server/monitoring/docker-compose.yml"))
    services = compose["services"]
    assert "aegis-prometheus" in services
    assert "aegis-grafana" in services
    assert "aegis-alertmanager" in services
    assert "aegis_shared" in services["aegis-prometheus"]["networks"]
    assert compose["networks"]["aegis_shared"]["external"] is True
    prom = _text("packaging/server/monitoring/prometheus.yml")
    assert "aegis-brain:8000" in prom and "aegis-kraken:8000" in prom
    assert "aegis-alertmanager:9093" in prom
    build = _text("scripts/build-server-deb.sh")
    assert "packaging/server/monitoring" in build
    assert "aegis-monitoring.service" in build
    assert "monitoring-env.sh" in build
    cli = _text("packaging/server/aegisctl.sh")
    assert "monitoring)" in cli
    assert "MONITORING_DIR" in cli and "MONITORING_ENV" in cli
    unit = _text("packaging/server/monitoring/aegis-monitoring.service")
    assert "ExecStart=/usr/local/lib/aegis/monitoring-up.sh" in unit
    assert "Documentation=https://github.com/Terminalkid09/aegis-ecosystem/blob/dev/docs/MONITORING.md" in unit
    env_script = _text("packaging/server/monitoring/monitoring-env.sh")
    assert "GRAFANA_ADMIN_PASSWORD" in env_script
    assert "MONITORING_BIND_ADDRESS" in env_script
    assert "GRAFANA_ROOT_URL" in env_script
    assert "MONITORING_BIND_ADDRESS" in _text("packaging/server/monitoring/docker-compose.yml")
    cli_text = _text("packaging/server/aegisctl.sh")
    for token in ("cmd_configure_monitoring", "cmd_configure_kraken", "cmd_credentials",
                  "--bind-address", "--cape-url", "--detonation-url", "--grafana-password-file"):
        assert token in cli_text, token
    monitoring_doc = _text("docs/MONITORING.md")
    assert "monitoring" in monitoring_doc
    assert "configure monitoring" in monitoring_doc
    assert "credentials monitoring" in monitoring_doc
    assert "MONITORING_BIND_ADDRESS" in monitoring_doc
    assert "05-deployment-monitoring.svg" in monitoring_doc
    assert "05-deployment-monitoring.svg" in _text("docs/ARCHITECTURE.md")
    msi = _text("scripts/build-server-msi.ps1")
    assert "packaging\\server\\monitoring" in msi
    assert "MONITORING.md" in msi
    windows_cli = _text("packaging/windows/server/aegisctl.ps1")
    windows_cfg = _text("packaging/windows/server/configure-server.ps1")
    assert "HasMonitoring" in windows_cli
    assert "Invoke-MonitoringCompose" in windows_cli
    for token in ("Cmd-ConfigureMonitoring", "Cmd-ConfigureKraken", "Cmd-Credentials",
                  "Cmd-SetupToken", "--bind-address", "--cape-url", "--grafana-password-file"):
        assert token in windows_cli, token
    assert "monitoring.env" in windows_cfg
    assert "GRAFANA_ADMIN_PASSWORD" in windows_cfg
    assert "MONITORING_BIND_ADDRESS" in windows_cfg
    assert "KRAKEN_CAPE_URL" in windows_cfg
    assert "KRAKEN_DETONATION_TIMEOUT_S" in windows_cfg
    assert (Path(__file__).resolve().parent / "test_windows_cli.ps1").is_file()
    assert "aegisctl setup-token" in _text("docs/AEGISCTL_CLI.md")


def test_kraken_optional_components_are_off_by_default_with_controller() -> None:
    import yaml

    root = yaml.safe_load(_text("docker-compose.yml"))
    kraken = yaml.safe_load(_text("packaging/server/kraken/docker-compose.yml"))
    up_script = _text("packaging/server/kraken/kraken-up.sh")
    for compose in (root, kraken):
        services = compose["services"]
        assert "aegis-kraken-control" in services
        assert "aegis-kraken-socket-proxy" in services
        proxy = services["aegis-kraken-socket-proxy"]
        assert "/var/run/docker.sock:/var/run/docker.sock" in proxy["volumes"]
        assert "kraken_docker_proxy" in proxy["networks"]
        assert "kraken_internal" not in proxy["networks"]
        assert proxy["cap_drop"] == ["ALL"]
        assert proxy["read_only"] is True
        control = services["aegis-kraken-control"]
        assert control["environment"]["INTERNAL_API_KEY"]
        assert control["environment"]["DOCKER_HOST"] == "tcp://aegis-kraken-socket-proxy:2375"
        assert not any("docker.sock" in str(v) for v in control.get("volumes", []))
        assert "kraken_internal" in control["networks"]
        assert "kraken_docker_proxy" in control["networks"]
        assert "default" not in control["networks"]
        assert "aegis-kraken-socket-proxy" in control["depends_on"]
        broker = services["aegis-kraken-broker"]
        assert broker["environment"]["DOCKER_HOST"] == "tcp://aegis-kraken-socket-proxy:2375"
        assert not any("docker.sock" in str(v) for v in broker.get("volumes", []))
        assert "kraken_internal" in broker["networks"]
        assert "kraken_docker_proxy" in broker["networks"]
        assert "aegis-kraken-socket-proxy" in broker["depends_on"]
        for name, service in services.items():
            if name != "aegis-kraken-socket-proxy":
                assert not any("docker.sock" in str(v) for v in service.get("volumes", [])), name
                assert "group_add" not in service, name
        kraken_app = services["aegis-kraken"]
        deps = kraken_app["depends_on"]
        assert "aegis-kraken-broker" not in deps
        assert "aegis-kraken-control" in deps
        assert (
            kraken_app["environment"]["KRAKEN_ACTIVATION_URL"]
            == "http://aegis-kraken-control:8200"
        )
    assert "create" in up_script
    assert "aegis-kraken aegis-kraken-control" in up_script
    assert "exec docker compose" in up_script


def test_kraken_package_ships_design_tokens_and_setup_container_hint() -> None:
    kraken_compose = _text("packaging/server/kraken/docker-compose.yml")
    dev_compose = _text("services/kraken/docker-compose.yml")
    root_compose = _text("docker-compose.yml")
    build = _text("scripts/build-server-deb.sh")
    windows_build = _text("scripts/build-server-msi.ps1")
    env_script = _text("packaging/server/kraken/kraken-env.sh")
    login = _text("services/kraken/app/templates/login.html")

    assert "DESIGN_TOKENS_PATH: /app/design-tokens.json" in kraken_compose
    assert "./design-tokens.json:/app/design-tokens.json:ro" in kraken_compose
    assert "SETUP_CONTAINER_NAME: ${KRAKEN_SETUP_CONTAINER:-aegis-kraken}" in kraken_compose
    assert "SETUP_CONTAINER_NAME=${KRAKEN_SETUP_CONTAINER:-kraken_app}" in dev_compose
    assert "SETUP_CONTAINER_NAME: aegis-kraken" in root_compose
    assert "KRAKEN_SETUP_CONTAINER=aegis-kraken" in env_script
    assert "frontend/src/lib/design-tokens.json" in build
    assert '"$app/design-tokens.json"' in build
    assert 'frontend\\src\\lib\\design-tokens.json' in windows_build
    assert '"design-tokens.json"' in windows_build
    assert "docker exec {{ setup_container }} python scripts/create_admin.py --setup-token" in login
    assert "setup-token kraken" in _text("packaging/server/kraken/README.md")


def test_shared_aegisctl_cli_is_installed_without_a_package_file_conflict() -> None:
    cli = _text("packaging/server/aegisctl.sh")
    build = _text("scripts/build-server-deb.sh")
    aegis_postinst = _text("packaging/server/aegis/postinst")
    kraken_postinst = _text("packaging/server/kraken/postinst")
    aegis_prerm = _text("packaging/server/aegis/prerm")
    kraken_prerm = _text("packaging/server/kraken/prerm")
    readme = _text("packaging/server/README.md")

    assert "Usage:" in cli
    assert "aegisctl <command> [component]" in cli
    assert "systemctl start --no-block" in cli
    assert "docker compose" in cli
    assert "aegisctl doctor" in cli
    assert "__VERSION__" in cli
    assert "$(require_components" not in cli
    assert "unknown component:" in cli
    assert "cmd_update" in cli
    assert "cmd_join" in cli
    assert "aegis-join.sh" in cli
    assert "--allow-downgrade" in cli
    assert "SHA-256 mismatch" in cli
    assert "latest_version" in cli

    assert "packaging/server/aegisctl.sh" in build
    assert "aegisctl-aegis" in build
    assert "aegisctl-kraken" in build
    assert "aegisctl-aegis 20" in aegis_postinst
    assert "aegisctl-kraken 10" in kraken_postinst
    assert "update-alternatives --remove aegisctl /usr/local/lib/aegis/aegisctl-aegis" in aegis_prerm
    assert "update-alternatives --remove aegisctl /usr/local/lib/aegis/aegisctl-kraken" in kraken_prerm
    assert "/usr/local/bin/aegisctl" in aegis_postinst
    assert "/usr/local/bin/aegisctl" in kraken_postinst
    assert "aegisctl status" in readme
    assert "aegisctl configure" in cli
    assert "aegisctl update" in cli
    assert "AEGIS_UI_PORT" in _text("docker-compose.yml")
    assert "AEGIS_UI_PORT" in _text("packaging/server/aegis/server-env.sh")
    assert "aegisctl_find_free_ui_port" in _text("packaging/server/aegis/ui-port.sh")
    assert "packaging/server/aegis/ui-port.sh" in build
    assert "packaging/server/aegis/ensure-ui-port.sh" in build
    assert "packaging/server/aegis/config" in build
    assert "ensure-ui-port.sh" in _text("packaging/server/aegis/build-server.sh")
    assert "help logs" in _text("scripts/tests/aegisctl_smoke.sh")
    assert "packaging/server/aegis/templates" in build
    assert "debconf" in _text("packaging/server/aegis/control")
    assert "db_get aegis/domain" in aegis_postinst
    assert "AEGIS_UI_PORT" in aegis_postinst


def test_windows_server_package_matrix_is_complete_and_edition_aware() -> None:
    wxs = _text("packaging/windows/server/aegis-server.wxs")
    build = _text("scripts/build-server-msi.ps1")
    config = _text("packaging/windows/server/configure-server.ps1")
    cli = _text("packaging/windows/server/aegisctl.ps1")
    readme = _text("packaging/server/README.md")
    docs = _text("docs/AEGISCTL_CLI.md")

    assert "AegisConfigDlg" in wxs
    assert 'Order="99"' in wxs
    assert "HAS_AEGIS" in wxs
    assert "AEGIS_DOMAIN" in wxs
    assert "ACME_EMAIL" in wxs
    assert "AEGIS_UI_PORT" in wxs
    assert "AegisctlPath" in wxs
    assert "ServerSettings" in wxs
    assert "ComponentGroupRef Id=\"Payload\"" in wxs
    assert "AllowDowngrades=\"yes\"" in wxs

    assert "ValidateSet(\"aegis\", \"kraken\", \"suite\")" in build
    assert '"aegis-server"' in build or "stem = \"aegis-server\"" in build
    assert '"kraken-server"' in build or "stem = \"kraken-server\"" in build
    assert '"aegis-suite"' in build or "stem = \"aegis-suite\"" in build
    assert "$stem-$Version-x64.msi" in build
    assert "Build-AegisPayload" in build
    assert "Build-KrakenPayload" in build
    assert "services\\kraken" in build
    assert "Copy-CommonPayload" in build
    assert "configure-server.ps1" in build
    assert "RELEASE_POLICY.md" in build

    assert "param(" in config
    assert "ValidateSet(\"aegis\", \"kraken\", \"suite\")" in config
    assert "kraken.env" in config
    assert "KRAKEN_DB_PASSWORD" in config
    assert "Assert-Domain" in config
    assert "ACME email is required for a public FQDN" in config
    assert "S-1-5-32-544" in config

    assert "__EDITION__" in cli
    assert "__REGISTRY_NAME__" in cli
    assert "Cmd-Update" in cli
    assert "Get-LatestVersion" in cli
    assert "Get-EditionAsset" in cli
    assert "SHA-256 mismatch" in cli
    assert "AllowDowngrades" in wxs
    assert "Assert-Admin" in cli
    assert "Main -Arguments $args" in cli
    assert "aegis-server-<version>-x64.msi" in readme
    assert "kraken-server-<version>-x64.msi" in readme
    assert "aegis-suite-<version>-x64.msi" in readme
    assert "aegis-suite-<version>-x64.msi" in docs
    assert "pre-login" in docs
    assert "aegisctl update" in docs


def test_release_update_policy_is_explicit_and_fail_closed() -> None:
    policy = _text("docs/RELEASE_POLICY.md")
    linux = _text("packaging/server/aegisctl.sh")
    windows = _text("packaging/windows/server/aegisctl.ps1")

    assert "5.0.x" in policy and "Current stable" in policy
    assert "4.3.x" in policy and "Previous minor" in policy
    assert "4.2.x" in policy and "End of life" in policy
    assert "verified database backup" in policy
    assert "Published Git tags and GitHub Releases are **immutable**" in policy
    assert "does not enable itself" in policy

    assert "cmd_update" in linux
    assert "sha256sum" in linux
    assert "latest_version" in linux
    assert "--allow-downgrade" in linux
    assert "RELEASE_POLICY" in linux or "release-policy" in linux
    assert "Cmd-Update" in windows
    assert "Get-FileHash" in windows
    assert "--allow-downgrade" in windows
    assert "RELEASE_POLICY" in windows


def test_build_script_emits_both_stacks_and_the_one_file_bundle() -> None:
    text = _text("scripts/build-server-deb.sh")
    assert "aegis_${VERSION}_amd64.deb" in text
    assert "kraken_${VERSION}_amd64.deb" in text
    assert "aegis-suite_${VERSION}_all.deb" in text
    assert "aegis-suite-${VERSION}.tar.gz" in text
    assert "SIGNING_MODE:-self-signed" in text
    assert "aegis-pilot-signing-key.asc" in text
    assert "--exclude=.ruff_cache" in text
    assert "--exclude=.pytest_cache" in text
    assert "apt-get install -y" in text
    assert "aegis-suite_[0-9]*_all.deb" in text
    assert "aegisctl url" in text
    assert "does not install them" in _text("packaging/server/README.md")
    assert "ui-port.sh" in _text("packaging/server/aegis/server-env.sh")
    assert "AEGIS_UI_PORT" in _text("docs/PACKAGING.md")
    assert "AEGISCTL_CLI.md" in _text("README.md")


def test_each_bundle_ships_a_scope_specific_readme() -> None:
    aegis = _text("packaging/server/aegis/README.md")
    kraken = _text("packaging/server/kraken/README.md")
    suite = _text("packaging/server/aegis-suite/README.md")

    assert aegis.startswith("# Aegis server bundle")
    assert "Not included" in aegis and "Kraken" in aegis and "aegis-agent" in aegis
    assert kraken.startswith("# Kraken server bundle")
    assert "does **not** install Aegis" in kraken
    assert suite.startswith("# Aegis Suite bundle")
    assert "Shared monitoring" in suite and "Endpoint agent installation" in suite

    build = _text("scripts/build-server-deb.sh")
    assert 'packaging/server/aegis/README.md' in build
    assert 'packaging/server/kraken/README.md' in build
    assert 'packaging/server/aegis-suite/README.md' in build
    assert 'cp "$ROOT/packaging/server/aegis-suite/README.md" "$bundle/README.md"' in build

    msi = _text("scripts/build-server-msi.ps1")
    assert '$editionDir = "aegis"' in msi
    assert '$editionDir = "kraken"' in msi
    assert '$editionDir = "aegis-suite"' in msi
    assert 'Join-Path $editionDir "README.md"' in msi


def test_start_wait_doctor_resources_and_release_publication() -> None:
    linux = _text("packaging/server/aegisctl.sh")
    windows = _text("packaging/windows/server/aegisctl.ps1")
    cli_docs = _text("docs/AEGISCTL_CLI.md")
    workflow = _text(".github/workflows/packaging.yml")
    packaging = _text("docs/PACKAGING.md")

    # --wait starts the unit synchronously, then polls Compose health.
    assert "wait_for_component" in linux
    assert "ps --status running" in linux
    assert "--timeout must be a number of seconds" in linux
    assert "defaults to 300" in cli_docs
    assert "--no-wait" in windows
    assert "function Wait-Component" in windows
    assert "status=running" in windows
    assert "health: starting" in windows

    # Doctor reports the memory budget and the WSL ceiling, not a guess.
    assert "Resources:" in linux
    assert "Docker engine limit" in linux
    assert "autoMemoryReclaim" in linux
    assert "WSL ceiling" in windows

    # An update must not block on debconf or conffile prompts.
    assert 'DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}"' in linux
    assert "--force-confdef" in linux
    assert "--force-confold" in linux

    # Only ICE61 is suppressed: the downgrade is intentional and documented.
    assert "-sice ICE61" in workflow
    assert "AllowDowngrades" in packaging or "ICE61" in packaging

    # The release job attaches packages to the release created by ci.yml and
    # never overwrites a published asset.
    assert "release_assets" in workflow
    assert "gh release upload" in workflow
    assert "already has $name" in workflow
    assert "pattern:" in workflow


def test_free_pilot_server_msi_self_signed_profile() -> None:
    msi = _text("scripts/build-server-msi.ps1")
    workflow = _text(".github/workflows/packaging.yml")
    signing_doc = _text("docs/RELEASE_SIGNING.md")
    checklist = _text("docs/RELEASE_CHECKLIST_5.0.md")

    assert "[switch]$SelfSigned" in msi
    assert "pilot-signing.cer" in msi
    assert 'elseif ($SelfSigned) { "self-signed" }' in msi
    assert "internal-pilot-root-and-trusted-publishers" in msi
    assert "TimestampServer" in msi
    assert "-SelfSigned" in workflow
    assert "*pilot-signing.cer" in workflow
    assert "free-only" in signing_doc
    assert "zero monetary spend" in checklist
    assert "--allow-pilot" in checklist and "--allow-self-signed" in checklist


def test_offline_variants_embed_verified_oci_and_never_pull() -> None:
    import yaml

    deb = _text("scripts/build-server-deb.sh")
    runtime = _text("packaging/server/offline-runtime.sh")
    server_build = _text("packaging/server/aegis/build-server.sh")
    server_up = _text("packaging/server/aegis/server-up.sh")
    kraken_build = _text("packaging/server/kraken/build-kraken.sh")
    kraken_up = _text("packaging/server/kraken/kraken-up.sh")
    monitoring_up = _text("packaging/server/monitoring/monitoring-up.sh")
    service = _text("packaging/server/aegis/aegis.service")
    helper = _text("deploy/airgap/offline-images.sh")

    for token in (
        "--offline-images",
        "OFFLINE_IMAGES",
        "aegis-offline_${VERSION}_amd64.deb",
        "kraken-offline_${VERSION}_amd64.deb",
        "aegis-suite-offline_${VERSION}_all.deb",
        "aegis-suite-${VERSION}-offline.tar.gz",
        "install_offline_payload",
        "apply_offline_control",
        "images.tar.gz.sha256",
        "images.tar.gz.images.txt",
        "offline-runtime.sh",
        "server-up.sh",
        "SHA-256 mismatch",
        "aegis-suite-offline_[0-9]*_all.deb",
        "aegis-offline_[0-9]*_amd64.deb",
        "build_aegis standard",
        "build_aegis offline",
        "build_suite standard",
        "build_suite offline",
    ):
        assert token in deb, token

    for token in ("SHA-256 mismatch", "docker load -i", "docker image inspect", "offline-images.ok"):
        assert token in runtime, token
    assert "offline_prepare /opt/aegis/server/offline" in server_build
    assert "aegis-offline-runtime.sh" in server_build
    assert "refusing to build from the network" in server_build
    assert "--no-build --pull never" in server_up
    assert "--no-build --pull never" in kraken_up
    assert "offline_prepare /opt/aegis/kraken/offline" in kraken_build
    assert "kraken-offline-runtime.sh" in kraken_build
    assert "refusing to build from the network" in kraken_build
    assert "aegis-offline-runtime.sh" in deb and "kraken-offline-runtime.sh" in deb
    assert "/usr/local/lib/aegis/aegis-offline-runtime.sh" in deb
    assert "/usr/local/lib/aegis/kraken-offline-runtime.sh" in deb
    assert "offline_prepare" in monitoring_up and "--no-build --pull never" in monitoring_up
    assert "ExecStart=/usr/local/lib/aegis/server-up.sh" in service

    # Built Kraken images have deterministic tags so one sealed archive matches
    # both the root Compose deployment and the standalone Kraken package.
    for path in ("docker-compose.yml", "packaging/server/kraken/docker-compose.yml"):
        compose = yaml.safe_load(_text(path))
        assert compose["services"]["aegis-kraken-broker"]["image"] == "aegis-kraken-broker:local"

    for token in ("--with-monitoring", "--profile", "packaging/server/monitoring/docker-compose.yml"):
        assert token in helper, token

    msi = _text("scripts/build-server-msi.ps1")
    for token in (
        "[string]$OfflineImages",
        "-offline-x64.msi",
        'Join-Path $PayloadDir "offline"',
        '"images.tar.gz"',
        '"images.tar.gz.sha256"',
        '"images.tar.gz.images.txt"',
        "offline archive SHA-256 mismatch",
        "offline = [bool]$OfflineImages",
        "AIRGAPPED_TACTICAL.md",
    ):
        assert token in msi, token

    ps_cli = _text("packaging/windows/server/aegisctl.ps1")
    for token in (
        "Initialize-OfflineImages",
        "offline-images.ok",
        "docker load -i",
        "docker image inspect",
        "--no-build",
        "--pull",
        "never",
        "offline images SHA-256 mismatch",
        "Start-MonitoringComponent -Offline:$offline",
    ):
        assert token in ps_cli, token


def test_cli_parity_offline_docs_and_ci_contract() -> None:
    cli_docs = _text("docs/AEGISCTL_CLI.md")
    packaging = _text("docs/PACKAGING.md")
    signing = _text("docs/RELEASE_SIGNING.md")
    readme = _text("packaging/server/README.md")
    workflow = _text(".github/workflows/packaging.yml")

    assert "Linux and Windows" in cli_docs
    assert "Package-embedded offline images" in cli_docs
    assert "aegis-offline" in cli_docs
    assert "Offline OCI variants" in packaging
    assert "--offline-images" in packaging
    assert "-OfflineImages" in packaging
    assert "SignPath Foundation" in packaging
    assert "SignPath Foundation" in signing
    assert "--with-monitoring" in packaging
    assert "Linux and Windows" in readme
    assert "Offline packages (OCI images embedded)" in readme
    assert "packaging_offline_contract:" in workflow
    assert "offline deb variants contract PASS" in workflow
    assert "Verify offline MSI variant (fixture contract)" in workflow
    assert "offline MSI variant contract PASS" in workflow


def test_production_server_deb_signing_is_wired_into_release() -> None:
    import yaml

    workflow_text = _text(".github/workflows/packaging.yml")
    workflow = yaml.safe_load(workflow_text)
    jobs = workflow["jobs"]

    job = jobs["production_linux_server"]
    assert job["environment"] == "production-signing"
    runs = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "scripts/signing_preflight.py --profile linux" in runs
    assert "SIGNING_MODE=production" in runs
    assert "build-server-deb.sh" in runs
    assert "gpg --batch --import" in runs
    assert "expected production signing" in runs
    assert ".signing.json" in runs
    upload = next(
        step for step in job["steps"]
        if str(step.get("uses", "")).startswith("actions/upload-artifact")
    )
    assert upload["with"]["name"] == "aegis-server-debs-production"
    upload_paths = str(upload["with"]["path"])
    for name in (
        "dist/aegis_5.0.0_amd64.deb*",
        "dist/kraken_5.0.0_amd64.deb*",
        "dist/aegis-suite_5.0.0_all.deb*",
        "dist/aegis-suite-5.0.0.tar.gz*",
        "dist/aegis-cape-5.0.0.tar.gz*",
        "dist/aegis-release-signing-key.asc",
    ):
        assert name in upload_paths, name

    release = jobs["release_assets"]
    assert "production_linux_server" in release["needs"]
    download = next(
        step for step in release["steps"]
        if step.get("name") == "Download packaged artifacts"
    )
    pattern = download["with"]["pattern"]
    assert "aegis-server-debs-production" in pattern
    assert "aegis-server-packages" not in pattern
    assert "aegis-server-msis-production" in pattern
    verify = next(
        step for step in release["steps"]
        if step.get("name") == "Verify the tag matches the artifacts"
    )
    assert "dist/*.deb" in verify["run"]
    assert ".signing.json" in verify["run"]
    assert "a public release requires production signing" in verify["run"]
    upload_release = next(
        step for step in release["steps"]
        if step.get("name") == "Upload without overwriting (published assets are immutable)"
    )
    assert "dist/aegis-release-signing-key.asc" in upload_release["run"]
    assert "dist/aegis-pilot-signing-key.asc" not in upload_release["run"]

    build = _text("scripts/build-server-deb.sh")
    assert "aegis-release-signing-key.asc" in build
