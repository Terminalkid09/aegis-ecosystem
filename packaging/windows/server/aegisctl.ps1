# aegisctl - operator CLI for the Aegis server on Windows.
#
# This is installed by aegis-server-<version>-x64.msi under
# C:\Program Files\Aegis Server\bin. It manages the same Compose stack as the
# Linux package, but there is no systemd: Docker Desktop supplies the daemon and
# `aegisctl start` is the bring-up command. It does not claim pre-login availability.

$ErrorActionPreference = "Stop"
$AegisctlVersion = "__VERSION__"
$Edition = "__EDITION__"
$RegistryName = "__REGISTRY_NAME__"
$RegistryKey = "HKLM:\Software\Aegis\$RegistryName"
$HasAegis = ($Edition -ne "kraken")
$HasKraken = ($Edition -ne "aegis")

$ServerRoot = if ($env:AEGIS_SERVER_ROOT) { $env:AEGIS_SERVER_ROOT } else {
    Split-Path -Parent $PSScriptRoot
}
$DataDir = if ($env:AEGIS_DATA_DIR) { $env:AEGIS_DATA_DIR } else {
    Join-Path $env:ProgramData "Aegis"
}
$AegisDir = Join-Path $ServerRoot "aegis"
$KrakenDir = Join-Path $ServerRoot "kraken"
$OfflineDir = Join-Path $ServerRoot "offline"
$OfflineArchive = Join-Path $OfflineDir "images.tar.gz"
$MonitoringDir = Join-Path $ServerRoot "monitoring"
$MonitoringComposeFile = Join-Path $MonitoringDir "docker-compose.yml"
$MonitoringEnvFile = Join-Path $DataDir "monitoring.env"
$MonitoringProjectName = "aegis-monitoring"
$HasMonitoring = ($Edition -eq "suite" -and (Test-Path -LiteralPath $MonitoringComposeFile))
$ComposeFile = if ($Edition -eq "kraken") {
    Join-Path $KrakenDir "docker-compose.yml"
} else {
    Join-Path $AegisDir "docker-compose.yml"
}
$EnvFile = Join-Path $DataDir $(if ($Edition -eq "kraken") { "kraken.env" } else { "server.env" })
$ConfigScript = Join-Path $PSScriptRoot "configure-server.ps1"
$ProjectName = if ($Edition -eq "kraken") { "aegis-kraken" } else { "aegis" }
$UpdateRepo = "Terminalkid09/aegis-ecosystem"
$UpdateBaseUrl = if ($env:AEGIS_UPDATE_BASE_URL) { $env:AEGIS_UPDATE_BASE_URL } else {
    "https://github.com/$UpdateRepo/releases/download"
}

$AegisServices = @(
    "aegis-postgres", "aegis-redis", "aegis-brain",
    "aegis-frontend", "aegis-caddy"
)
$KrakenCoreServices = @(
    "aegis-kraken", "aegis-kraken-control"
)
$KrakenServices = @(
    "aegis-kraken-db", "aegis-kraken-redis", "aegis-kraken-init",
    "aegis-kraken-control", "aegis-kraken-broker", "aegis-kraken-sandbox-image",
    "aegis-kraken", "aegis-kraken-rdp", "aegis-kraken-sensors"
)

function Usage {
    @'
aegisctl - manage the installed Aegis server on Windows

Usage:
  aegisctl <command> [component] [options]
  aegisctl <component> [command] [options]
  aegisctl help [command]

Components:
  aegis       Aegis server: Brain, dashboard, PostgreSQL, Redis, Caddy
  kraken      Kraken deception stack: app, sensors, broker, RDP, databases
  monitoring  shared Prometheus, Grafana and Alertmanager (aegis-suite only)
  all         both stacks, plus shared monitoring on aegis-suite (default)

Commands:
  start       Build missing images (or load a verified embedded offline OCI
              archive) and start the selected stack; --wait is the default,
              --no-wait returns immediately.
  stop        Stop the selected stack; data volumes and secrets are kept.
  restart     Stop and start the selected stack.
  status      Show the running containers for the selected stack.
  ps          Show Docker Compose containers and health.
  logs        Show container logs; use -f to follow and --tail N for a limit.
  doctor      Check Docker Desktop, Compose, files, port and memory use.
  url         Print the public and local dashboard URLs.
  configure   Set Aegis URL/port, Kraken/CAPEv2 endpoints, or monitoring bind/URL/ports.
  credentials Print operator URLs and generated credentials (Administrator only).
  setup-token Create/print a one-time token for the first admin UI setup.
  update      Install a release MSI, update the CLI and restart the stack.
  version     Print the CLI, edition and installed server version.
  help        Show this help, or detailed help for one command.

Examples:
  aegisctl start
  aegisctl start --wait --timeout 600
  aegisctl start --no-wait
  aegisctl start kraken
  aegisctl start monitoring
  aegisctl kraken restart
  aegisctl status
  aegisctl logs aegis --tail 200
  aegisctl logs aegis -f
  aegisctl configure --domain soc.example.com --email ops@example.com
  aegisctl configure --port 3005
  aegisctl configure monitoring --bind-address 10.8.0.5 --grafana-url https://soc-monitoring.example.com
  aegisctl configure kraken --cape-url https://cape.lab.example --cape-token-file C:\Aegis\cape.token
  aegisctl credentials monitoring
  aegisctl setup-token aegis
  aegisctl update --check
  aegisctl update --version 4.2.1 --allow-downgrade --yes
  aegisctl url

Privileges:
  configure, credentials and update require an elevated PowerShell because they
  write C:\ProgramData\Aegis\*.env and install the MSI. start/stop/restart need
  access to Docker Desktop; they do not need a Windows service account.
  `aegisctl configure <component>` with no options is read-only.

Dashboard URL and port:
  The dashboard binds to 127.0.0.1:3000 by default. At install/first
  start, a busy 3000 is replaced with the first free port in 3000-3099 and the
  selected value is written to server.env. A public URL is configured with
  AEGIS_DOMAIN, ACME_EMAIL and PUBLIC_BASE_URL.

Exit status:
  0  success
  1  a container, port, Docker or file operation failed
  2  invalid command, component or option

Files:
  C:\Program Files\Aegis Server\aegis        Compose project and source
  C:\Program Files\Aegis Server\bin          aegisctl and configuration scripts
  C:\ProgramData\Aegis\server.env            secrets and public URL settings
    C:\ProgramData\Aegis\secrets              optional secret files
  C:\ProgramData\Aegis\monitoring.env       shared monitoring credentials and ports (suite)
  C:\Program Files\Aegis Suite\monitoring   shared monitoring Compose stack (suite)

Windows boundary:
  Docker Desktop is per-user. This package installs the server files and the
  global `aegisctl` command, but it does not create a pre-login Windows service. Run
  `aegisctl start` after logging in, or use a scheduled task at logon. A true
  pre-login server requires a per-machine container runtime or native services.
'@
}

function CommandUsage([string]$Command) {
    switch ($Command) {
        "start" {
            @'
Usage: aegisctl start [aegis|kraken|monitoring|all] [--wait] [--no-wait] [--timeout SECONDS]

Build missing images with Docker Compose and start the selected stack. The first
start needs network access to the base-image registries and can take several
minutes. `aegisctl start kraken` starts only the Kraken services; `aegisctl start` starts
both stacks.

By default the command polls the project until at least one container is running
and none is starting or unhealthy; --wait makes that explicit for scripts shared
with Linux. Stopped one-shot services (database init, sandbox image loader) do
not count as failures. --no-wait returns as soon as Compose created the
containers. --timeout defaults to 300 seconds.
'@
        }
        "stop" {
            @'
Usage: aegisctl stop [aegis|kraken|monitoring|all]

Stop the selected containers. The named volumes and C:\ProgramData\Aegis are
kept. Use `aegisctl start` to bring the stack back.
'@
        }
        "restart" {
            @'
Usage: aegisctl restart [aegis|kraken|monitoring|all]

Stop and start the selected stack. Use this after `aegisctl configure`.
'@
        }
        "status" {
            @'
Usage: aegisctl status [aegis|kraken|monitoring|all]

Show the Docker containers for the selected stack. There is no systemd unit on
Windows; Docker Desktop must be running for the containers to be visible.
'@
        }
        "ps" {
            @'
Usage: aegisctl ps [aegis|kraken|monitoring|all]

Show Docker Compose containers, health and published ports.
'@
        }
        "logs" {
            @'
Usage: aegisctl logs [aegis|kraken|monitoring|all] [--tail N] [-f|--follow]

Show container logs. The default tail is 100 lines. -f follows until Ctrl-C.
'@
        }
        "doctor" {
            @'
Usage: aegisctl doctor

Check the Docker CLI, Compose v2, Docker Desktop daemon, installed files and
server.env. It does not start or change anything. A failed check returns 1.
'@
        }
        "url" {
            @'
Usage: aegisctl url [aegis|kraken|monitoring|all]

Print the public dashboard URL and local dashboard URL from server.env, plus the
Kraken endpoint and suite path and the monitoring bind address, Grafana URL and
Prometheus/Alertmanager endpoints.
'@
        }
        "configure" {
            @'
Usage:
  aegisctl configure [aegis] [options]
  aegisctl configure kraken [options]
  aegisctl configure monitoring [options]

Without a component the command configures Aegis (or Kraken on a Kraken-only
package). With no options it prints the current values and changes nothing.

Aegis options:
  --domain FQDN           Public DNS name, for example soc.example.com.
  --email ADDRESS         ACME account email; required for a public FQDN.
  --public-url URL        Public origin, for example https://soc.example.com.
  --port PORT             Local 127.0.0.1 dashboard port (1-65535).
  --restart|--no-restart  Restart the Aegis stack after writing.

Kraken options:
  --port PORT             Local 127.0.0.1 Kraken port (1-65535).
  --public-base-path PATH Suite path behind Caddy (default /kraken; empty for /).
  --ingest-url URL        Brain ingest URL used by Kraken signed ingest.
  --native                Enable Kraken native QEMU/KVM detonation (default provider; a golden image must be provisioned on the host).
  --cape-url URL          Enable CAPEv2 detonation against this CAPE API URL.
  --cape-token-file FILE  Read the CAPE API token from a one-line file.
  --cape-machine NAME     CAPE VM/machine name (optional).
  --cape-poll-interval N  CAPE poll interval in seconds (1-3600).
  --detonation-url URL    Enable generic HTTP detonation against this URL.
  --detonation-token-file FILE  Read the detonation token from a one-line file.
  --detonation-timeout N  Detonation timeout in seconds (5-3600).
  --disable-cape|--disable-detonation  Disable detonation.
  --restart|--no-restart  Restart the Kraken stack after writing.

Monitoring options (aegis-suite only):
  --bind-address IP       Host IP/interface for published ports (default
                          127.0.0.1; use the VPN interface IP to expose only on VPN).
  --grafana-port PORT     Published Grafana port (default 3001).
  --prometheus-port PORT  Published Prometheus port (default 9090).
  --alertmanager-port PORT Published Alertmanager port (default 9093).
  --grafana-url URL       Public origin Grafana uses in links (GRAFANA_ROOT_URL).
  --retention VALUE       Prometheus retention, for example 30d (default 14d).
  --grafana-password-file FILE  Set a new Grafana admin password (12+ chars).
  --restart|--no-restart  Restart the monitoring stack after writing.

General:
  -h, --help              Show this help.

The command preserves existing secrets and unrelated settings. A busy Aegis port
is a hard error unless the start-time fallback changes it. Kraken token values are
never printed; the default provider is native QEMU/KVM and CAPEv2/HTTP are opt-in;
changing a detonation URL without a new token file clears the old token. Monitoring:
binding a non-loopback address exposes Grafana, Prometheus and
Alertmanager on that interface; restrict access with VPN/firewall or a TLS
authenticated proxy. The Go agents send telemetry to Aegis Brain, not Prometheus.
'@
        }
        "credentials" {
            @'
Usage: aegisctl credentials [aegis|kraken|monitoring|all]

Print dashboard/service URLs and generated operator credentials from the
installed env files. Administrator only. It prints the monitoring Grafana admin
password, the Aegis API and agent enrollment keys and service URLs. It never
prints database, JWT, ingest or SSO secrets. For the first Aegis or Kraken admin
use `aegisctl setup-token`; no default UI password is shipped.
'@
        }
        "setup-token" {
            @'
Usage: aegisctl setup-token [aegis|kraken|all]

Create and print a single-use token for creating the first administrator in
the dashboard. Run it after `aegisctl start` from an elevated PowerShell. The
token is valid for 30 minutes and stops working once an admin exists. Only the
SHA-256 hash is stored, so the token is shown only in this command output.
'@
        }
        "update" {
            @'
Usage: aegisctl update [options]

Install a release MSI for this edition, update the CLI and, unless disabled,
restart the stack. The MSI must match the installed edition (Aegis Server,
Kraken Server or Aegis Suite). The updater verifies the SHA-256 sidecar before
running msiexec and preserves the current FQDN/email/port properties.

Options:
  --version VERSION   Install an explicit version, for example 4.2.1.
  --latest            Use the latest non-prerelease GitHub release.
  --from PATH|URL     Local directory, local MSI, or release base URL.
  --sha256 HEX        Expected SHA-256 when the sidecar is unavailable.
  --check             Show current and target versions; change nothing.
  --allow-downgrade   Permit an older version after a verified DB backup.
  --no-restart        Update files but do not restart the stack.
  --yes               Do not ask for confirmation.
  --dry-run           Print the resolved artifact and checksum only.
  -h, --help          Show this help.

The release policy is in docs/RELEASE_POLICY.md. Older versions may remain
installable while their assets exist, but only the current and previous minor
lines receive fixes. A downgrade can require a database restore; it is never
silently assumed safe.
'@
        }
        "version" {
            "Usage: aegisctl version`n`nPrint the CLI, edition and installed server version."
        }
        default {
            "aegisctl: unknown command: $Command"
            return 2
        }
    }
}

function Fail([string]$Message) {
    Write-Host "aegisctl: $Message" -ForegroundColor Red
    exit 1
}

function UsageError([string]$Message) {
    Write-Host "aegisctl: $Message" -ForegroundColor Red
    exit 2
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin([string]$Action) {
    if (-not (Test-Admin)) {
        Fail "$Action requires an elevated PowerShell (Run as Administrator)"
    }
}

function Read-Env {
    $values = [ordered]@{}
    if (-not (Test-Path -LiteralPath $EnvFile)) { return $values }
    try {
        foreach ($line in [IO.File]::ReadAllLines($EnvFile)) {
            if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
                $values[$matches[1]] = $matches[2]
            }
        }
    } catch [UnauthorizedAccessException] {
        # server.env is intentionally Administrators/SYSTEM-only. Read-only
        # commands fall back to the public values stored in HKLM.
        return ([ordered]@{})
    }
    return $values
}

function EnvValue([string]$Key, [string]$Default = "") {
    $values = Read-Env
    if ($values.Contains($Key) -and "$($values[$Key])" -ne "") { return "$($values[$Key])" }
    return $Default
}

function RegistryValue([string]$Name, [string]$Default = "") {
    if (-not (Test-Path $RegistryKey)) { return $Default }
    $item = Get-ItemProperty -Path $RegistryKey -Name $Name -ErrorAction SilentlyContinue
    if ($item -and "$($item.$Name)" -ne "") { return "$($item.$Name)" }
    return $Default
}

function Get-EnvFileValue([string]$Path, [string]$Key, [string]$Default = "") {
    if (-not (Test-Path -LiteralPath $Path)) { return $Default }
    try {
        foreach ($line in [IO.File]::ReadAllLines($Path)) {
            if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$' -and $matches[1] -eq $Key -and $matches[2] -ne "") {
                return $matches[2]
            }
        }
    } catch [UnauthorizedAccessException] {
        return $Default
    }
    return $Default
}

function Write-Env([System.Collections.Specialized.OrderedDictionary]$Values) {
    $lines = foreach ($key in $Values.Keys) { "$key=$($Values[$key])" }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($EnvFile, (($lines -join "`n") + "`n"), $utf8)
}

function Set-Env([string]$Key, [string]$Value) {
    $values = Read-Env
    $values[$Key] = $Value
    Write-Env $values
}

function Read-EnvPathValues([string]$Path) {
    $values = [ordered]@{}
    if (-not (Test-Path -LiteralPath $Path)) { return $values }
    try {
        foreach ($line in [IO.File]::ReadAllLines($Path)) {
            if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
                $values[$matches[1]] = $matches[2]
            }
        }
    } catch [UnauthorizedAccessException] {
        return ([ordered]@{})
    }
    return $values
}

function Set-PrivateAclPath([string]$Path) {
    $icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
    & $icacls $Path /inheritance:r /grant:r "*S-1-5-32-544:(F)" "*S-1-5-18:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not restrict permissions on $Path" }
}

function Write-EnvPathValues([string]$Path, [System.Collections.Specialized.OrderedDictionary]$Values) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $lines = foreach ($key in $Values.Keys) { "$key=$($Values[$key])" }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, (($lines -join "`n") + "`n"), $utf8)
    Set-PrivateAclPath $Path
}

function Set-EnvFileValue([string]$Path, [string]$Key, [string]$Value) {
    $values = Read-EnvPathValues $Path
    $values[$Key] = $Value
    Write-EnvPathValues $Path $values
}

function Read-SecretFile([string]$Path, [string]$Label) {
    if (-not (Test-Path -LiteralPath $Path)) { Fail "$Label file not found: $Path" }
    try {
        $lines = @([IO.File]::ReadAllLines($Path) |
            ForEach-Object { $_.TrimEnd("`r") } |
            Where-Object { $_ -ne "" })
    } catch {
        Fail "$Label file is not readable: $Path"
    }
    if ($lines.Count -ne 1) { Fail "$Label file must contain exactly one non-empty line" }
    $value = [string]$lines[0]
    if ($value -match '\s') { Fail "$Label must not contain spaces or tabs" }
    return $value
}

function Assert-HttpUrl([string]$Value, [string]$Label) {
    if ($Value -notmatch '^https?://\S+$') {
        UsageError "$Label must start with http:// or https:// and have no spaces"
    }
}

function Assert-PortValue([string]$Value, [string]$Label) {
    if ($Value -notmatch '^\d+$' -or [int]$Value -lt 1 -or [int]$Value -gt 65535) {
        UsageError "$Label must be between 1 and 65535"
    }
}

function Assert-BindAddress([string]$Value) {
    if ($Value -match '^\d{1,3}(\.\d{1,3}){3}$') {
        foreach ($octet in $Value.Split(".")) {
            if ([int]$octet -gt 255 -or ($octet.Length -gt 1 -and $octet.StartsWith("0"))) {
                UsageError "invalid bind address: $Value"
            }
        }
        return
    }
    if ($Value -match '^[0-9A-Fa-f:]+$' -and $Value.Contains(":")) { return }
    UsageError "invalid bind address: $Value"
}

function Get-ConnectHost([string]$BindAddress) {
    if ($BindAddress -eq "0.0.0.0") { return "127.0.0.1" }
    if ($BindAddress -in @("::", "::0")) { return "[::1]" }
    if ($BindAddress.Contains(":")) { return "[$BindAddress]" }
    return $BindAddress
}

function Get-NormalizedRetention([string]$Value) {
    if ($Value -match '^\d+$') {
        if ($Value.Length -gt 6 -or [int]$Value -lt 1) { UsageError "invalid retention: $Value" }
        return "${Value}d"
    }
    if ($Value -match '^[1-9]\d{0,8}[smhdwy]$') { return $Value }
    UsageError "invalid retention: $Value (use days or a value like 12h, 30d, 4w)"
}

function Add-Origin([string]$Origin) {
    $origins = EnvValue "ALLOWED_ORIGINS" ""
    $parts = @($origins -split ',' | Where-Object { $_ -ne "" })
    if ($parts -notcontains $Origin) { $parts += $Origin }
    Set-Env "ALLOWED_ORIGINS" ($parts -join ",")
}

function Test-PortInUse([int]$Port) {
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        return $false
    } catch {
        return $true
    } finally {
        if ($listener) { try { $listener.Stop() } catch { } }
    }
}

function Find-FreePort([int]$Preferred) {
    if (-not (Test-PortInUse $Preferred)) { return $Preferred }
    for ($candidate = 3000; $candidate -le 3099; $candidate++) {
        if (-not (Test-PortInUse $candidate)) { return $candidate }
    }
    Fail "dashboard port $Preferred is busy and no free port exists in 3000-3099"
}

function Test-DockerCli {
    return [bool](Get-Command docker.exe -ErrorAction SilentlyContinue)
}

function Test-Compose {
    if (-not (Test-DockerCli)) { return $false }
    $output = & docker compose version 2>$null
    return ($LASTEXITCODE -eq 0 -and "$output" -match "Docker Compose version")
}

function Test-Daemon {
    if (-not (Test-DockerCli)) { return $false }
    $output = & docker info --format '{{.ServerVersion}}' 2>$null
    return ($LASTEXITCODE -eq 0 -and "$output" -ne "")
}

function Require-Docker {
    if (-not (Test-DockerCli)) {
        Fail "docker.exe not found; install Docker Desktop and enable WSL 2 integration"
    }
    if (-not (Test-Compose)) {
        Fail "docker compose v2 not available; update Docker Desktop"
    }
    if (-not (Test-Daemon)) {
        Fail "Docker Desktop is not running; start it and wait for 'Docker Desktop is running'"
    }
}

function Invoke-Compose {
    param(
        [string[]]$ComposeArgs,
        [switch]$KrakenProfile
    )
    if (-not (Test-Path -LiteralPath $ComposeFile)) {
        Fail "Compose file is missing: $ComposeFile"
    }
    $all = @("compose", "--env-file", $EnvFile, "-f", $ComposeFile)
    if ($KrakenProfile) { $all += @("--profile", "kraken") }
    $all += $ComposeArgs
    & docker @all
    if ($LASTEXITCODE -ne 0) {
        Fail "docker compose failed with exit code $LASTEXITCODE"
    }
}

function Invoke-MonitoringCompose {
    param([string[]]$ComposeArgs)
    if (-not (Test-Path -LiteralPath $MonitoringComposeFile)) {
        Fail "shared monitoring Compose file is missing: $MonitoringComposeFile"
    }
    if (-not (Test-Path -LiteralPath $MonitoringEnvFile)) { Initialize-MonitoringEnv }
    $all = @("compose", "--env-file", $MonitoringEnvFile, "-f", $MonitoringComposeFile) + $ComposeArgs
    & docker @all
    if ($LASTEXITCODE -ne 0) { Fail "docker compose failed with exit code $LASTEXITCODE" }
}

function Initialize-MonitoringEnv {
    if (Test-Path -LiteralPath $MonitoringEnvFile) { return }
    if (-not (Test-Path -LiteralPath $ConfigScript)) {
        Fail "configuration script is missing: $ConfigScript"
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ConfigScript `
        -InstallRoot $ServerRoot -DataDir $DataDir -Edition $Edition -AllowPortFallback
    if ($LASTEXITCODE -ne 0) {
        Fail "shared monitoring environment generation failed; run aegisctl configure as Administrator"
    }
    if (-not (Test-Path -LiteralPath $MonitoringEnvFile)) {
        Fail "monitoring.env was not generated by $ConfigScript"
    }
}

function Ensure-MonitoringNetwork {
    & docker network inspect aegis_shared *> $null
    if ($LASTEXITCODE -ne 0) {
        & docker network create aegis_shared *> $null
        if ($LASTEXITCODE -ne 0) {
            Fail "could not create the aegis_shared Docker network"
        }
    }
}

function Start-MonitoringComponent([switch]$Offline) {
    Initialize-MonitoringEnv
    Ensure-MonitoringNetwork
    $upArgs = @("up", "-d", "--remove-orphans")
    if ($Offline) {
        $upArgs = $upArgs + @("--no-build", "--pull", "never")
    }
    Invoke-MonitoringCompose -ComposeArgs $upArgs
}

function Initialize-Env {
    if (Test-Path -LiteralPath $EnvFile) { return }
    if (-not (Test-Path -LiteralPath $ConfigScript)) {
        Fail "configuration script is missing: $ConfigScript"
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ConfigScript `
        -InstallRoot $ServerRoot -DataDir $DataDir -Edition $Edition -AllowPortFallback
    if ($LASTEXITCODE -ne 0) {
        Fail "initial $([IO.Path]::GetFileName($EnvFile)) generation failed; run aegisctl configure as Administrator"
    }
}

function Port-InUseByOther([int]$Port) {
    $own = & docker ps --filter "name=aegis-frontend" --format "{{.Names}}" 2>$null
    if ($LASTEXITCODE -eq 0 -and "$own" -match "aegis-frontend") {
        return $false
    }
    return Test-PortInUse $Port
}

function Guard-UiPort {
    $current = EnvValue "AEGIS_UI_PORT" "3000"
    if ($current -notmatch '^\d+$') { return }
    if (-not (Port-InUseByOther ([int]$current))) { return }
    $replacement = Find-FreePort ([int]$current)
    Set-Env "AEGIS_UI_PORT" ([string]$replacement)
    Add-Origin "http://localhost:$replacement"
    Write-Host "aegisctl: dashboard port $current is busy; switched to $replacement" -ForegroundColor Yellow
}

function Assert-ComponentSupported([string]$Component) {
    if ($Component -eq "aegis" -and -not $HasAegis) {
        UsageError "this package is Kraken only; Aegis commands are unavailable"
    }
    if ($Component -eq "kraken" -and -not $HasKraken) {
        UsageError "this package is Aegis only; install aegis-suite for Kraken"
    }
    if ($Component -eq "monitoring" -and -not $HasMonitoring) {
        UsageError "shared monitoring is installed only by aegis-suite on Windows"
    }
    if ($Component -notin @("aegis", "kraken", "monitoring", "all")) {
        UsageError "unknown component: $Component (use aegis, kraken, monitoring, or all)"
    }
}

function Initialize-OfflineImages([string]$Component) {
    if (-not (Test-Path -LiteralPath $OfflineArchive)) { return $false }
    if (-not (Test-Path -LiteralPath "$OfflineArchive.sha256")) {
        Fail "offline images checksum sidecar missing: $OfflineArchive.sha256"
    }
    if (-not (Test-Path -LiteralPath "$OfflineArchive.images.txt")) {
        Fail "offline images manifest missing: $OfflineArchive.images.txt"
    }
    $expected = ((Get-Content -LiteralPath "$OfflineArchive.sha256" -TotalCount 1) -split '\s+')[0].ToLowerInvariant()
    if (-not $expected) { Fail "offline images checksum sidecar is empty: $OfflineArchive.sha256" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $OfflineArchive).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Fail "offline images SHA-256 mismatch for $OfflineArchive (expected $expected, got $actual)"
    }
    $marker = Join-Path $DataDir "offline-images.ok"
    $loaded = ""
    if (Test-Path -LiteralPath $marker) {
        $loaded = (Get-Content -LiteralPath $marker -Raw).Trim()
    }
    if ($loaded -ne $actual) {
        Write-Host "Loading verified offline images: $OfflineArchive" -ForegroundColor Cyan
        & docker load -i $OfflineArchive
        if ($LASTEXITCODE -ne 0) { Fail "offline images failed to load: $OfflineArchive" }
        foreach ($line in Get-Content -LiteralPath "$OfflineArchive.images.txt") {
            if ($line -match '^\S+\s+(\S.*)$') {
                $ref = $Matches[1].Trim()
                & docker image inspect $ref *> $null
                if ($LASTEXITCODE -ne 0) { Fail "offline image missing after load: $ref" }
            }
        }
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
        Set-Content -LiteralPath $marker -Value $actual -Encoding ascii -NoNewline
    }
    return $true
}

function Build-IfNeeded([string]$Component) {
    $markers = @()
    switch ($Component) {
        "aegis" { $markers = @("aegis.images.ok") }
        "kraken" { $markers = @("kraken.images.ok") }
        "all" {
            if ($Edition -eq "aegis") { $markers = @("aegis.images.ok") }
            elseif ($Edition -eq "kraken") { $markers = @("kraken.images.ok") }
            else { $markers = @("aegis.images.ok", "kraken.images.ok") }
        }
    }
    $missing = @($markers | Where-Object { -not (Test-Path -LiteralPath (Join-Path $DataDir $_)) })
    if ($missing.Count -eq 0) { return }
    $profile = ($Edition -eq "suite" -and $Component -ne "aegis")
    Write-Host "Building $Component Docker images (first start can take several minutes)..." -ForegroundColor Cyan
    Invoke-Compose -ComposeArgs @("build") -KrakenProfile:$profile
    foreach ($marker in $markers) {
        New-Item -ItemType File -Path (Join-Path $DataDir $marker) -Force | Out-Null
    }
}

function Wait-Component([string]$Component, [int]$Timeout, [string]$Project = "") {
    # Compose --wait treats a one-shot service that exits 0 (init, sandbox image
    # loader) as a failure, so poll the running containers instead: the same
    # contract as the Linux CLI, which ignores stopped one-shot services.
    if (-not $Project) { $Project = $ProjectName }
    $deadline = (Get-Date).AddSeconds($Timeout)
    while ($true) {
        $rows = @(& docker ps --filter "label=com.docker.compose.project=$Project" `
            --filter "status=running" --format "{{.Names}}|{{.Status}}" 2>$null)
        $rows = @($rows | Where-Object { $_ })
        $bad = @($rows | Where-Object { $_ -match 'unhealthy|health: starting' })
        if ($rows.Count -gt 0 -and $bad.Count -eq 0) {
            Write-Host "Ready ${Component}: $($rows.Count) container(s) running" -ForegroundColor Green
            return
        }
        if ((Get-Date) -ge $deadline) {
            Fail "timed out after ${Timeout}s waiting for $Component; check: aegisctl ps $Component and aegisctl logs $Component"
        }
        Start-Sleep -Seconds 5
    }
}

function Start-Component([string]$Component, [int]$WaitTimeout = 300, [bool]$NoWait = $false) {
    Assert-ComponentSupported $Component
    $profile = ($Edition -eq "suite" -and $Component -ne "aegis")
    $offline = Initialize-OfflineImages $Component
    $offlineArgs = @()
    if ($offline) {
        $offlineArgs = @("--no-build", "--pull", "never")
    }
    if ($Component -eq "monitoring") {
        Start-MonitoringComponent -Offline:$offline
        if (-not $NoWait) { Wait-Component "monitoring" $WaitTimeout -Project $MonitoringProjectName }
        return
    }
    $upArgs = @("up", "-d", "--remove-orphans") + $offlineArgs
    $createArgs = @("create") + $offlineArgs
    $startMonitoring = ($Component -eq "all" -and $HasMonitoring)
    switch ($Component) {
        "aegis" {
            Guard-UiPort
            if (-not $offline) { Build-IfNeeded "aegis" }
            Invoke-Compose -ComposeArgs $upArgs
        }
        "kraken" {
            if (-not (Test-Path -LiteralPath $EnvFile)) { Initialize-Env }
            if (-not $offline) { Build-IfNeeded "kraken" }
            Invoke-Compose -ComposeArgs $createArgs -KrakenProfile:$profile
            Invoke-Compose -ComposeArgs ($upArgs + $KrakenCoreServices) -KrakenProfile:$profile
        }
        "all" {
            if ($HasAegis) { Guard-UiPort }
            if (-not $offline) { Build-IfNeeded "all" }
            if ($HasKraken) {
                Invoke-Compose -ComposeArgs $createArgs -KrakenProfile:$profile
                if ($HasAegis) {
                    Invoke-Compose -ComposeArgs ($upArgs + $AegisServices + $KrakenCoreServices) -KrakenProfile:$profile
                } else {
                    Invoke-Compose -ComposeArgs ($upArgs + $KrakenCoreServices) -KrakenProfile:$profile
                }
            } else {
                Invoke-Compose -ComposeArgs $upArgs
            }
        }
    }
    if ($startMonitoring) { Start-MonitoringComponent -Offline:$offline }
    if (-not $NoWait) {
        Wait-Component $Component $WaitTimeout
        if ($startMonitoring) { Wait-Component "monitoring" $WaitTimeout -Project $MonitoringProjectName }
    }
}

function Stop-Component([string]$Component) {
    Assert-ComponentSupported $Component
    $profile = ($Edition -eq "suite" -and $Component -ne "aegis")
    if ($Component -eq "monitoring") {
        if (Test-Path -LiteralPath $MonitoringComposeFile) {
            Invoke-MonitoringCompose -ComposeArgs @("down")
        }
        return
    }
    switch ($Component) {
        "aegis" {
            Invoke-Compose -ComposeArgs (@("stop") + $AegisServices)
        }
        "kraken" {
            Invoke-Compose -ComposeArgs (@("stop") + $KrakenServices) -KrakenProfile:$profile
        }
        "all" {
            Invoke-Compose -ComposeArgs @("down") -KrakenProfile:$profile
            if ($HasMonitoring) {
                Invoke-MonitoringCompose -ComposeArgs @("down")
            }
        }
    }
}

function Cmd-Start([string]$Component, [string[]]$Options) {
    $timeout = 300
    $noWait = $false
    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "--wait" { }
            "--no-wait" { $noWait = $true }
            "--timeout" {
                if ($i + 1 -ge $Options.Count) { UsageError "--timeout requires seconds" }
                $timeout = $Options[$i + 1]
                $i++
            }
            default { UsageError "unknown start option: $($Options[$i])" }
        }
    }
    if ("$timeout" -notmatch '^\d+$') { UsageError "--timeout must be a number of seconds" }
    Assert-Admin "aegisctl start"
    Initialize-Env
    Require-Docker
    Start-Component $Component -WaitTimeout ([int]$timeout) -NoWait:$noWait
    if ($noWait) {
        Write-Host "Started $Component; health checks may still be running. Check with: aegisctl status" -ForegroundColor Green
    } else {
        Write-Host "Started $Component. Check with: aegisctl status" -ForegroundColor Green
    }
}

function Cmd-Stop([string]$Component) {
    Assert-Admin "aegisctl stop"
    Require-Docker
    Stop-Component $Component
    Write-Host "Stopped $Component." -ForegroundColor Green
}

function Cmd-Restart([string]$Component) {
    Assert-Admin "aegisctl restart"
    Require-Docker
    Stop-Component $Component
    Start-Component $Component
    Write-Host "Restarted $Component." -ForegroundColor Green
}

function Cmd-Status([string]$Component) {
    Assert-ComponentSupported $Component
    if (-not (Test-DockerCli)) {
        Write-Host "docker.exe not found; install Docker Desktop" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Daemon)) {
        Write-Host "Docker Desktop is not running" -ForegroundColor Red
        exit 1
    }
    Write-Host "== $Component =="
    $format = "{{.Names}}`t{{.Status}}`t{{.Ports}}"
    if ($Component -eq "monitoring") {
        $rows = @(& docker ps -a --filter "label=com.docker.compose.project=$MonitoringProjectName" --format $format 2>$null)
    } else {
        $rows = @(& docker ps -a --filter "label=com.docker.compose.project=$ProjectName" --format $format 2>$null)
        $rows = @($rows | Where-Object {
            if (-not $_) { return $false }
            if ($Component -eq "all") {
                if ($Edition -eq "aegis") { return ($_ -notmatch '^aegis-kraken') }
                if ($Edition -eq "kraken") { return ($_ -match '^aegis-kraken') }
                return $true
            }
            if ($Component -eq "kraken") { return ($_ -match '^aegis-kraken') }
            return ($_ -notmatch '^aegis-kraken')
        } | Sort-Object -Unique)
        if ($Component -eq "all" -and $HasMonitoring) {
            $rows += @(& docker ps -a --filter "label=com.docker.compose.project=$MonitoringProjectName" --format $format 2>$null)
        }
    }
    $rows = @($rows | Where-Object { $_ } | Sort-Object -Unique)
    if ($rows.Count -eq 0) {
        Write-Host "no containers"
    } else {
        $rows | ForEach-Object { Write-Host $_ }
    }
}

function Cmd-Ps([string]$Component) {
    Assert-ComponentSupported $Component
    Require-Docker
    if ($Component -eq "monitoring") {
        Invoke-MonitoringCompose -ComposeArgs @("ps")
        return
    }
    $profile = ($Edition -eq "suite" -and $Component -ne "aegis")
    Invoke-Compose -ComposeArgs @("ps") -KrakenProfile:$profile
    if ($Component -eq "all" -and $HasMonitoring) {
        Invoke-MonitoringCompose -ComposeArgs @("ps")
    }
}

function Cmd-Logs([string]$Component, [string[]]$Options) {
    $follow = $false
    $tail = "100"
    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "-f" { $follow = $true }
            "--follow" { $follow = $true }
            "--tail" {
                if ($i + 1 -ge $Options.Count) { UsageError "--tail requires a number" }
                $tail = $Options[$i + 1]
                $i++
            }
            "-n" {
                if ($i + 1 -ge $Options.Count) { UsageError "-n requires a number" }
                $tail = $Options[$i + 1]
                $i++
            }
            default { UsageError "unknown logs option: $($Options[$i])" }
        }
    }
    if ($tail -notmatch '^\d+$') { UsageError "--tail must be a number" }
    Assert-ComponentSupported $Component
    Require-Docker
    $profile = ($Edition -eq "suite" -and $Component -ne "aegis")
    $composeArgs = @("logs", "--tail", $tail)
    if ($follow) { $composeArgs += "-f" }
    if ($Component -eq "monitoring") {
        Invoke-MonitoringCompose -ComposeArgs $composeArgs
        return
    }
    Invoke-Compose -ComposeArgs $composeArgs -KrakenProfile:$profile
    if ($Component -eq "all" -and $HasMonitoring) {
        Invoke-MonitoringCompose -ComposeArgs $composeArgs
    }
}

function Cmd-Doctor {
    $rc = 0
    if (Test-DockerCli) {
        Write-Host "OK    docker CLI found"
    } else {
        Write-Host "FAIL  docker CLI not found"
        $rc = 1
    }
    if (Test-Compose) {
        Write-Host "OK    docker compose v2 found"
    } else {
        Write-Host "FAIL  docker compose v2 not found"
        $rc = 1
    }
    if (Test-Daemon) {
        Write-Host "OK    Docker Desktop daemon is reachable"
    } else {
        Write-Host "FAIL  Docker Desktop is not running or not reachable"
        $rc = 1
    }
    if (Test-Path -LiteralPath $ComposeFile) {
        Write-Host "OK    Compose project found: $ComposeFile"
    } else {
        Write-Host "FAIL  Compose project missing: $ComposeFile"
        $rc = 1
    }
    if (Test-Path -LiteralPath $EnvFile) {
        Write-Host "OK    environment found: $EnvFile"
        if ($HasAegis) {
            $port = EnvValue "AEGIS_UI_PORT" "3000"
            if ($port -match '^\d+$' -and (Test-PortInUse ([int]$port))) {
                Write-Host "WARN  dashboard port $port is already in use; aegisctl start will use a free port"
            } else {
                Write-Host "OK    dashboard port $port is free"
            }
        }
    } else {
        Write-Host "FAIL  environment missing: $EnvFile; run aegisctl start as Administrator"
        $rc = 1
    }
    if ($HasMonitoring) {
        if (Test-Path -LiteralPath $MonitoringComposeFile) {
            Write-Host "OK    shared monitoring compose found: $MonitoringComposeFile"
        } else {
            Write-Host "FAIL  shared monitoring compose missing: $MonitoringComposeFile"
            $rc = 1
        }
        if (Test-Path -LiteralPath $MonitoringEnvFile) {
            Write-Host "OK    monitoring environment found: $MonitoringEnvFile"
        } else {
            Write-Host "WARN  monitoring environment missing: $MonitoringEnvFile; aegisctl start monitoring creates it"
        }
    }
    Write-Host ""
    Write-Host "Resources:"
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $total = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        $free = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
        Write-Host ("INFO  host memory: {0:N1} GiB total, {1:N1} GiB free" -f $total, $free)
    } catch {
        Write-Host "WARN  cannot read host memory"
    }
    $wslConfig = Join-Path $env:USERPROFILE ".wslconfig"
    if (Test-Path -LiteralPath $wslConfig) {
        $limit = @(Get-Content -LiteralPath $wslConfig -ErrorAction SilentlyContinue |
            Where-Object { $_ -match '^\s*memory\s*=' })
        if ($limit.Count -gt 0) {
            Write-Host "INFO  WSL ceiling $($limit[0].Trim()) (VM limit, includes Docker Desktop and page cache)"
        } else {
            Write-Host "WARN  .wslconfig has no memory= ceiling; Docker Desktop can grow to half the host RAM"
        }
    } else {
        Write-Host "WARN  no %USERPROFILE%\.wslconfig; Docker Desktop can grow to half the host RAM"
        Write-Host "      Set memory= and autoMemoryReclaim=gradual to bound it."
    }
    if (Test-Daemon) {
        $engineMem = & docker info --format "{{.MemTotal}}" 2>$null
        $engineCpu = & docker info --format "{{.NCPU}}" 2>$null
        if ("$engineMem" -match '^\d+$') {
            Write-Host ("INFO  Docker engine limit: {0:N1} GiB across {1} CPU" -f ([double]$engineMem / 1GB), $engineCpu)
        }
        & docker stats --no-stream --format "INFO  usage {{.Name}}: {{.MemUsage}} ({{.MemPerc}})" 2>$null |
            Select-Object -First 12 | ForEach-Object { Write-Host $_ }
    }

    if (Test-Admin) {
        Write-Host "OK    running elevated (configure available)"
    } else {
        Write-Host "WARN  not elevated; aegisctl configure requires Administrator"
    }
    return $rc
}

function Cmd-Url([string]$Component) {
    Assert-ComponentSupported $Component
    if ($HasAegis -and ($Component -eq "aegis" -or $Component -eq "all")) {
        $domain = EnvValue "AEGIS_DOMAIN" (RegistryValue "Domain" "aegis.local")
        $port = EnvValue "AEGIS_UI_PORT" (RegistryValue "UiPort" "3000")
        $public = EnvValue "PUBLIC_BASE_URL" ""
        if (-not $public) { $public = "https://$domain" }
        $public = $public.TrimEnd('/')
        Write-Host "Aegis dashboard: $public/  (local: http://localhost:$port)"
    }
    if ($HasKraken -and ($Component -eq "kraken" -or $Component -eq "all")) {
        $krakenPort = EnvValue "KRAKEN_PORT_EXTERNAL" "8001"
        $base = EnvValue "KRAKEN_PUBLIC_BASE_PATH" ""
        Write-Host "Kraken: http://127.0.0.1:$krakenPort$($base.TrimEnd('/'))/  (suite: via Aegis Caddy)"
    }
    if ($HasMonitoring -and ($Component -eq "monitoring" -or $Component -eq "all")) {
        $grafanaPort = Get-EnvFileValue $MonitoringEnvFile "GRAFANA_PORT_EXTERNAL" "3001"
        $promPort = Get-EnvFileValue $MonitoringEnvFile "PROM_PORT_EXTERNAL" "9090"
        $alertPort = Get-EnvFileValue $MonitoringEnvFile "ALERTMANAGER_PORT_EXTERNAL" "9093"
        $bindAddress = Get-EnvFileValue $MonitoringEnvFile "MONITORING_BIND_ADDRESS" "127.0.0.1"
        $connectHost = Get-ConnectHost $bindAddress
        $grafanaRoot = Get-EnvFileValue $MonitoringEnvFile "GRAFANA_ROOT_URL" "http://localhost:$grafanaPort"
        Write-Host "Monitoring Grafana: $($grafanaRoot.TrimEnd('/'))/  (published on ${bindAddress}:$grafanaPort)"
        Write-Host "Prometheus: http://${connectHost}:$promPort/  Alertmanager: http://${connectHost}:$alertPort/"
    }
}

function Cmd-ConfigureAegis([string[]]$Options) {
    $domain = ""
    $email = ""
    $port = ""
    $publicUrl = ""
    $restart = $false

    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "--domain" {
                if ($i + 1 -ge $Options.Count) { UsageError "--domain requires a hostname" }
                $domain = $Options[$i + 1]; $i++
            }
            "--email" {
                if ($i + 1 -ge $Options.Count) { UsageError "--email requires an address" }
                $email = $Options[$i + 1]; $i++
            }
            "--port" {
                if ($i + 1 -ge $Options.Count) { UsageError "--port requires a number" }
                $port = $Options[$i + 1]; $i++
            }
            "--public-url" {
                if ($i + 1 -ge $Options.Count) { UsageError "--public-url requires an origin" }
                $publicUrl = $Options[$i + 1]; $i++
            }
            "--restart" { $restart = $true }
            "--no-restart" { $restart = $false }
            "-h" { CommandUsage "configure"; return }
            "--help" { CommandUsage "configure"; return }
            default { UsageError "unknown configure option: $($Options[$i])" }
        }
    }

    $changed = ($domain -or $email -or $port -or $publicUrl)
    if (-not $changed) {
        $values = Read-Env
        $currentDomain = if ($values.Contains("AEGIS_DOMAIN")) { $values["AEGIS_DOMAIN"] } else { RegistryValue "Domain" "aegis.local" }
        $currentEmail = if ($values.Contains("ACME_EMAIL")) { $values["ACME_EMAIL"] } else { RegistryValue "Email" "internal" }
        $currentPort = if ($values.Contains("AEGIS_UI_PORT")) { $values["AEGIS_UI_PORT"] } else { RegistryValue "UiPort" "3000" }
        $currentPublic = if ($values.Contains("PUBLIC_BASE_URL")) { $values["PUBLIC_BASE_URL"] } else { "https://$currentDomain" }
        Write-Host "Aegis domain:  $currentDomain"
        Write-Host "ACME email:   $currentEmail"
        Write-Host "Public URL:   $($currentPublic.TrimEnd('/'))"
        Write-Host "Local URL:    http://localhost:$currentPort"
        return
    }

    Assert-Admin "aegisctl configure"
    $psArgs = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $ConfigScript,
        "-InstallRoot", $ServerRoot, "-DataDir", $DataDir, "-Edition", $Edition, "-Update"
    )
    if ($domain) { $psArgs += @("-Domain", $domain) }
    if ($email) { $psArgs += @("-Email", $email) }
    if ($port) { $psArgs += @("-UiPort", $port) }
    if ($publicUrl) { $psArgs += @("-PublicUrl", $publicUrl) }
    & powershell.exe @psArgs
    if ($LASTEXITCODE -ne 0) { Fail "configuration was not written" }

    if ($restart) {
        Require-Docker
        Start-Component "all"
        Write-Host "Restarted Aegis and Kraken." -ForegroundColor Green
    } else {
        Write-Host "Apply with: aegisctl restart"
    }
}

function EnvValuesValue($Values, [string]$Key, [string]$Default = "") {
    if ($Values.Contains($Key) -and "$($Values[$Key])" -ne "") { return "$($Values[$Key])" }
    return $Default
}

function Cmd-ConfigureMonitoring([string[]]$Options) {
    $bindAddress = ""
    $grafanaPort = ""
    $promPort = ""
    $alertPort = ""
    $grafanaUrl = ""
    $retention = ""
    $grafanaPasswordFile = ""
    $restart = $false
    $changed = $false

    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "--bind-address" {
                if ($i + 1 -ge $Options.Count) { UsageError "--bind-address requires an IP address" }
                $bindAddress = $Options[$i + 1]; $changed = $true; $i++
            }
            "--grafana-port" {
                if ($i + 1 -ge $Options.Count) { UsageError "--grafana-port requires a port" }
                $grafanaPort = $Options[$i + 1]; $changed = $true; $i++
            }
            "--prometheus-port" {
                if ($i + 1 -ge $Options.Count) { UsageError "--prometheus-port requires a port" }
                $promPort = $Options[$i + 1]; $changed = $true; $i++
            }
            "--alertmanager-port" {
                if ($i + 1 -ge $Options.Count) { UsageError "--alertmanager-port requires a port" }
                $alertPort = $Options[$i + 1]; $changed = $true; $i++
            }
            "--grafana-url" {
                if ($i + 1 -ge $Options.Count) { UsageError "--grafana-url requires an http(s) URL" }
                $grafanaUrl = $Options[$i + 1]; $changed = $true; $i++
            }
            "--retention" {
                if ($i + 1 -ge $Options.Count) { UsageError "--retention requires a value such as 30d" }
                $retention = $Options[$i + 1]; $changed = $true; $i++
            }
            "--grafana-password-file" {
                if ($i + 1 -ge $Options.Count) { UsageError "--grafana-password-file requires a file" }
                $grafanaPasswordFile = $Options[$i + 1]; $changed = $true; $i++
            }
            "--restart" { $restart = $true }
            "--no-restart" { $restart = $false }
            "-h" { CommandUsage "configure"; return }
            "--help" { CommandUsage "configure"; return }
            default { UsageError "unknown monitoring configure option: $($Options[$i])" }
        }
    }

    $curBind = Get-EnvFileValue $MonitoringEnvFile "MONITORING_BIND_ADDRESS" "127.0.0.1"
    $curGrafanaPort = Get-EnvFileValue $MonitoringEnvFile "GRAFANA_PORT_EXTERNAL" "3001"
    $curPromPort = Get-EnvFileValue $MonitoringEnvFile "PROM_PORT_EXTERNAL" "9090"
    $curAlertPort = Get-EnvFileValue $MonitoringEnvFile "ALERTMANAGER_PORT_EXTERNAL" "9093"
    $curRoot = Get-EnvFileValue $MonitoringEnvFile "GRAFANA_ROOT_URL" ""
    if (-not $curRoot) { $curRoot = "http://localhost:$curGrafanaPort" }
    $curRetention = Get-EnvFileValue $MonitoringEnvFile "PROM_RETENTION_DAYS" "14d"

    if (-not $changed) {
        Write-Host "Monitoring bind address: $curBind"
        Write-Host "Grafana URL:  $($curRoot.TrimEnd('/'))/"
        Write-Host "Grafana port: $curGrafanaPort  Prometheus port: $curPromPort  Alertmanager port: $curAlertPort"
        Write-Host "Prometheus retention: $curRetention"
        if (Test-Path -LiteralPath $MonitoringEnvFile) {
            $adminUser = Get-EnvFileValue $MonitoringEnvFile "GRAFANA_ADMIN_USER" "admin"
            Write-Host "Grafana admin: $adminUser (password hidden; run: aegisctl credentials monitoring)"
        } else {
            Write-Host "Monitoring environment is not created yet; run: aegisctl start monitoring"
        }
        return
    }

    Assert-Admin "aegisctl configure monitoring"
    if (-not (Test-Path -LiteralPath $MonitoringEnvFile)) { Initialize-MonitoringEnv }
    $newBind = if ($bindAddress) { $bindAddress } else { $curBind }
    Assert-BindAddress $newBind
    $newGrafanaPort = if ($grafanaPort) { $grafanaPort } else { $curGrafanaPort }
    $newPromPort = if ($promPort) { $promPort } else { $curPromPort }
    $newAlertPort = if ($alertPort) { $alertPort } else { $curAlertPort }
    Assert-PortValue $newGrafanaPort "Grafana port"
    Assert-PortValue $newPromPort "Prometheus port"
    Assert-PortValue $newAlertPort "Alertmanager port"
    if ($newGrafanaPort -eq $newPromPort -or $newGrafanaPort -eq $newAlertPort -or $newPromPort -eq $newAlertPort) {
        UsageError "monitoring ports must be different"
    }
    if ($grafanaUrl) {
        Assert-HttpUrl $grafanaUrl "Grafana URL"
        $newRoot = $grafanaUrl.TrimEnd('/')
    } else {
        $newRoot = $curRoot
        if ($newGrafanaPort -ne $curGrafanaPort -and $curRoot -eq "http://localhost:$curGrafanaPort") {
            $newRoot = "http://localhost:$newGrafanaPort"
        }
    }
    $newRetention = if ($retention) { Get-NormalizedRetention $retention } else { $curRetention }
    $newPassword = ""
    if ($grafanaPasswordFile) {
        $newPassword = Read-SecretFile $grafanaPasswordFile "Grafana password"
        if ($newPassword.Length -lt 12) { UsageError "Grafana password must be at least 12 characters" }
    }

    $values = Read-EnvPathValues $MonitoringEnvFile
    $values["MONITORING_BIND_ADDRESS"] = $newBind
    $values["PROM_PORT_EXTERNAL"] = $newPromPort
    $values["GRAFANA_PORT_EXTERNAL"] = $newGrafanaPort
    $values["ALERTMANAGER_PORT_EXTERNAL"] = $newAlertPort
    $values["PROM_RETENTION_DAYS"] = $newRetention
    $values["GRAFANA_ROOT_URL"] = $newRoot
    if (-not $values.Contains("GRAFANA_ADMIN_USER")) { $values["GRAFANA_ADMIN_USER"] = "admin" }
    if ($newPassword) { $values["GRAFANA_ADMIN_PASSWORD"] = $newPassword }
    Write-EnvPathValues $MonitoringEnvFile $values

    Write-Host "Configured monitoring: bind $newBind, Grafana $newRoot/ (port $newGrafanaPort), Prometheus $newPromPort, Alertmanager $newAlertPort, retention $newRetention"
    if ($newPassword) { Write-Host "Grafana admin password updated." }
    if ($newBind -notin @("127.0.0.1", "::1")) {
        Write-Host "Warning: monitoring ports are published on $newBind; expose them only on a VPN/trusted network or behind an authenticated TLS proxy." -ForegroundColor Yellow
    }
    if ($restart) {
        Require-Docker
        Start-MonitoringComponent
        Write-Host "Restarted monitoring." -ForegroundColor Green
    } else {
        Write-Host "Apply with: aegisctl restart monitoring"
    }
}

function Cmd-ConfigureKraken([string[]]$Options) {
    $port = ""
    $basePath = ""
    $basePathSet = $false
    $ingestUrl = ""
    $capeUrl = ""
    $capeTokenFile = ""
    $capeMachine = ""
    $capeMachineSet = $false
    $capePoll = ""
    $detonationUrl = ""
    $detonationTokenFile = ""
    $timeout = ""
    $native = $false
    $disable = $false
    $restart = $false
    $changed = $false

    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "--port" {
                if ($i + 1 -ge $Options.Count) { UsageError "--port requires a port" }
                $port = $Options[$i + 1]; $changed = $true; $i++
            }
            "--public-base-path" {
                if ($i + 1 -ge $Options.Count) { UsageError "--public-base-path requires a path or empty string" }
                $basePath = [string]$Options[$i + 1]; $basePathSet = $true; $changed = $true; $i++
            }
            "--ingest-url" {
                if ($i + 1 -ge $Options.Count) { UsageError "--ingest-url requires an http(s) URL" }
                $ingestUrl = $Options[$i + 1]; $changed = $true; $i++
            }
            "--cape-url" {
                if ($i + 1 -ge $Options.Count) { UsageError "--cape-url requires an http(s) URL" }
                $capeUrl = $Options[$i + 1]; $changed = $true; $i++
            }
            "--cape-token-file" {
                if ($i + 1 -ge $Options.Count) { UsageError "--cape-token-file requires a file" }
                $capeTokenFile = $Options[$i + 1]; $changed = $true; $i++
            }
            "--cape-machine" {
                if ($i + 1 -ge $Options.Count) { UsageError "--cape-machine requires a value (may be empty)" }
                $capeMachine = [string]$Options[$i + 1]; $capeMachineSet = $true; $changed = $true; $i++
            }
            "--cape-poll-interval" {
                if ($i + 1 -ge $Options.Count) { UsageError "--cape-poll-interval requires seconds" }
                $capePoll = $Options[$i + 1]; $changed = $true; $i++
            }
            "--detonation-url" {
                if ($i + 1 -ge $Options.Count) { UsageError "--detonation-url requires an http(s) URL" }
                $detonationUrl = $Options[$i + 1]; $changed = $true; $i++
            }
            "--detonation-token-file" {
                if ($i + 1 -ge $Options.Count) { UsageError "--detonation-token-file requires a file" }
                $detonationTokenFile = $Options[$i + 1]; $changed = $true; $i++
            }
            "--detonation-timeout" {
                if ($i + 1 -ge $Options.Count) { UsageError "--detonation-timeout requires seconds" }
                $timeout = $Options[$i + 1]; $changed = $true; $i++
            }
            "--native" { $native = $true; $changed = $true }
            "--disable-cape" { $disable = $true; $changed = $true }
            "--disable-detonation" { $disable = $true; $changed = $true }
            "--restart" { $restart = $true }
            "--no-restart" { $restart = $false }
            "-h" { CommandUsage "configure"; return }
            "--help" { CommandUsage "configure"; return }
            default { UsageError "unknown kraken configure option: $($Options[$i])" }
        }
    }

    $values = Read-EnvPathValues $EnvFile
    $curPort = EnvValuesValue $values "KRAKEN_PORT_EXTERNAL" "8001"
    $curBase = EnvValuesValue $values "KRAKEN_PUBLIC_BASE_PATH" ""
    $curIngest = EnvValuesValue $values "KRAKEN_INGEST_URL" ""
    $curEnabled = EnvValuesValue $values "KRAKEN_DETONATION_ENABLED" "false"
    $curProvider = EnvValuesValue $values "KRAKEN_DETONATION_PROVIDER" "native"
    $curCapeUrl = EnvValuesValue $values "KRAKEN_CAPE_URL" ""
    $curCapeMachine = EnvValuesValue $values "KRAKEN_CAPE_MACHINE" ""
    $curDetUrl = EnvValuesValue $values "KRAKEN_DETONATION_URL" ""
    $curTimeout = EnvValuesValue $values "KRAKEN_DETONATION_TIMEOUT_S" "120"

    if (-not $changed) {
        Write-Host "Kraken port: $curPort"
        $shownBase = if ($curBase) { $curBase } else { "/" }
        Write-Host "Public base path: $shownBase"
        $shownIngest = if ($curIngest) { $curIngest } else { "(not set)" }
        Write-Host "Ingest URL: $shownIngest"
        if ($curEnabled -eq "true" -and $curProvider -eq "cape") {
            $machineSuffix = if ($curCapeMachine) { " machine $curCapeMachine" } else { "" }
            Write-Host "Detonation: CAPEv2 $curCapeUrl$machineSuffix"
        } elseif ($curEnabled -eq "true" -and $curProvider -eq "http") {
            Write-Host "Detonation: HTTP $curDetUrl"
        } elseif ($curEnabled -eq "true") {
            Write-Host "Detonation: Kraken native (QEMU/KVM)"
        } else {
            Write-Host "Detonation: disabled"
        }
        Write-Host "Detonation timeout: ${curTimeout}s"
        return
    }

    if ($disable -and ($capeUrl -or $capeTokenFile -or $capeMachineSet -or $capePoll -or $detonationUrl -or $detonationTokenFile -or $timeout)) {
        UsageError "--disable-* cannot be combined with detonation endpoint options"
    }
    if ($capeUrl -and $detonationUrl) { UsageError "use --cape-url or --detonation-url, not both" }
    if ($native -and ($disable -or $capeUrl -or $capeTokenFile -or $capeMachineSet -or $capePoll -or $detonationUrl -or $detonationTokenFile)) {
        UsageError "use --native, --cape-url or --detonation-url, not together"
    }

    Assert-Admin "aegisctl configure kraken"
    if (-not (Test-Path -LiteralPath $EnvFile)) {
        Initialize-Env
        $values = Read-EnvPathValues $EnvFile
        $curPort = EnvValuesValue $values "KRAKEN_PORT_EXTERNAL" "8001"
        $curBase = EnvValuesValue $values "KRAKEN_PUBLIC_BASE_PATH" ""
        $curIngest = EnvValuesValue $values "KRAKEN_INGEST_URL" ""
        $curEnabled = EnvValuesValue $values "KRAKEN_DETONATION_ENABLED" "false"
        $curProvider = EnvValuesValue $values "KRAKEN_DETONATION_PROVIDER" "native"
        $curCapeUrl = EnvValuesValue $values "KRAKEN_CAPE_URL" ""
        $curCapeMachine = EnvValuesValue $values "KRAKEN_CAPE_MACHINE" ""
        $curDetUrl = EnvValuesValue $values "KRAKEN_DETONATION_URL" ""
        $curTimeout = EnvValuesValue $values "KRAKEN_DETONATION_TIMEOUT_S" "120"
    }

    $newPort = if ($port) { $port } else { $curPort }
    if ($port) { Assert-PortValue $newPort "port" }
    $newBase = $curBase
    if ($basePathSet) {
        if ($basePath -match '\s' -or ($basePath -ne "" -and -not $basePath.StartsWith("/"))) {
            UsageError "public base path must be empty or start with / and contain no spaces"
        }
        $newBase = $basePath
        if ($newBase -eq "/") { $newBase = "" }
        $newBase = $newBase.TrimEnd("/")
    }
    if ($ingestUrl) { Assert-HttpUrl $ingestUrl "ingest URL"; $ingestUrl = $ingestUrl.TrimEnd("/") }
    if ($capeUrl) { Assert-HttpUrl $capeUrl "CAPE URL"; $capeUrl = $capeUrl.TrimEnd("/") }
    if ($detonationUrl) { Assert-HttpUrl $detonationUrl "detonation URL"; $detonationUrl = $detonationUrl.TrimEnd("/") }
    if ($capePoll) {
        if ($capePoll -notmatch '^\d+$' -or [int]$capePoll -lt 1 -or [int]$capePoll -gt 3600) {
            UsageError "CAPE poll interval must be between 1 and 3600 seconds"
        }
    }
    if ($timeout) {
        if ($timeout -notmatch '^\d+$' -or [int]$timeout -lt 5 -or [int]$timeout -gt 3600) {
            UsageError "detonation timeout must be between 5 and 3600 seconds"
        }
    }
    $capeToken = ""
    if ($capeTokenFile) { $capeToken = Read-SecretFile $capeTokenFile "CAPE token" }
    $detToken = ""
    if ($detonationTokenFile) { $detToken = Read-SecretFile $detonationTokenFile "detonation token" }

    $mode = ""
    if ($disable) { $mode = "disable" }
    elseif ($native) { $mode = "native" }
    elseif ($capeUrl -or $capeTokenFile -or $capeMachineSet -or $capePoll) { $mode = "cape" }
    elseif ($detonationUrl -or $detonationTokenFile) { $mode = "http" }

    foreach ($pair in @(
        @("KRAKEN_PORT_EXTERNAL", $curPort),
        @("KRAKEN_PUBLIC_BASE_PATH", $curBase),
        @("KRAKEN_INGEST_URL", $curIngest),
        @("KRAKEN_DETONATION_ENABLED", $curEnabled),
        @("KRAKEN_DETONATION_PROVIDER", $curProvider),
        @("KRAKEN_DETONATION_URL", $curDetUrl),
        @("KRAKEN_DETONATION_TOKEN", ""),
        @("KRAKEN_DETONATION_TIMEOUT_S", $curTimeout),
        @("KRAKEN_CAPE_URL", $curCapeUrl),
        @("KRAKEN_CAPE_API_TOKEN", ""),
        @("KRAKEN_CAPE_MACHINE", $curCapeMachine),
        @("KRAKEN_CAPE_POLL_INTERVAL_S", "5")
    )) {
        if (-not $values.Contains($pair[0])) { $values[$pair[0]] = $pair[1] }
    }

    if ($port) { $values["KRAKEN_PORT_EXTERNAL"] = $newPort }
    if ($basePathSet) { $values["KRAKEN_PUBLIC_BASE_PATH"] = $newBase }
    if ($ingestUrl) { $values["KRAKEN_INGEST_URL"] = $ingestUrl }
    if ($timeout -and $mode -ne "disable") { $values["KRAKEN_DETONATION_TIMEOUT_S"] = $timeout }

    switch ($mode) {
        "disable" {
            $values["KRAKEN_DETONATION_ENABLED"] = "false"
            $values["KRAKEN_DETONATION_PROVIDER"] = "native"
        }
        "native" {
            $values["KRAKEN_DETONATION_ENABLED"] = "true"
            $values["KRAKEN_DETONATION_PROVIDER"] = "native"
        }
        "cape" {
            $effectiveCape = if ($capeUrl) { $capeUrl } else { $curCapeUrl }
            if (-not $effectiveCape) { UsageError "--cape-url is required to enable CAPEv2 detonation" }
            $values["KRAKEN_DETONATION_ENABLED"] = "true"
            $values["KRAKEN_DETONATION_PROVIDER"] = "cape"
            if ($capeUrl) { $values["KRAKEN_CAPE_URL"] = $capeUrl }
            if ($capeToken) {
                $values["KRAKEN_CAPE_API_TOKEN"] = $capeToken
            } elseif ($capeUrl -and $capeUrl -ne $curCapeUrl) {
                $values["KRAKEN_CAPE_API_TOKEN"] = ""
                Write-Host "Detonation URL changed without --cape-token-file; cleared the old CAPE token."
            }
            if ($capeMachineSet) { $values["KRAKEN_CAPE_MACHINE"] = $capeMachine }
            if ($capePoll) { $values["KRAKEN_CAPE_POLL_INTERVAL_S"] = $capePoll }
        }
        "http" {
            $effectiveDet = if ($detonationUrl) { $detonationUrl } else { $curDetUrl }
            if (-not $effectiveDet) { UsageError "--detonation-url is required to enable HTTP detonation" }
            if ($curProvider -eq "cape" -and -not $detonationUrl) {
                UsageError "--detonation-url is required when switching Kraken from CAPEv2 to HTTP detonation"
            }
            $values["KRAKEN_DETONATION_ENABLED"] = "true"
            $values["KRAKEN_DETONATION_PROVIDER"] = "http"
            if ($detonationUrl) { $values["KRAKEN_DETONATION_URL"] = $detonationUrl }
            if ($detToken) {
                $values["KRAKEN_DETONATION_TOKEN"] = $detToken
            } elseif ($detonationUrl -and $detonationUrl -ne $curDetUrl) {
                $values["KRAKEN_DETONATION_TOKEN"] = ""
                Write-Host "Detonation URL changed without --detonation-token-file; cleared the old detonation token."
            }
        }
    }

    Write-EnvPathValues $EnvFile $values
    $enabledNow = [string]$values["KRAKEN_DETONATION_ENABLED"]
    $providerNow = [string]$values["KRAKEN_DETONATION_PROVIDER"]
    $portNow = [string]$values["KRAKEN_PORT_EXTERNAL"]
    $baseNow = [string]$values["KRAKEN_PUBLIC_BASE_PATH"]
    $ingestNow = [string]$values["KRAKEN_INGEST_URL"]
    Write-Host "Configured Kraken: port $portNow, base path $baseNow, ingest $ingestNow"
    if ($enabledNow -eq "true" -and $providerNow -eq "cape") {
        $capeUrlNow = [string]$values["KRAKEN_CAPE_URL"]
        $capeTokenState = if ([string]$values["KRAKEN_CAPE_API_TOKEN"]) { "set" } else { "empty" }
        Write-Host "Detonation: CAPEv2 $capeUrlNow (token $capeTokenState)"
    } elseif ($enabledNow -eq "true" -and $providerNow -eq "http") {
        $detUrlNow = [string]$values["KRAKEN_DETONATION_URL"]
        $detTokenState = if ([string]$values["KRAKEN_DETONATION_TOKEN"]) { "set" } else { "empty" }
        Write-Host "Detonation: HTTP $detUrlNow (token $detTokenState)"
    } elseif ($enabledNow -eq "true") {
        Write-Host "Detonation: Kraken native (QEMU/KVM)"
    } else {
        Write-Host "Detonation: disabled"
    }
    if ($restart) {
        Require-Docker
        Start-Component "kraken"
        Write-Host "Restarted Kraken." -ForegroundColor Green
    } else {
        Write-Host "Apply with: aegisctl restart kraken"
    }
}

function Cmd-Configure([string]$Component, [string[]]$Options) {
    if ($Component -eq "all") {
        if ($HasAegis) { $Component = "aegis" }
        elseif ($HasKraken) { $Component = "kraken" }
        elseif ($HasMonitoring) { $Component = "monitoring" }
    }
    Assert-ComponentSupported $Component
    switch ($Component) {
        "aegis" { Cmd-ConfigureAegis $Options }
        "kraken" { Cmd-ConfigureKraken $Options }
        "monitoring" { Cmd-ConfigureMonitoring $Options }
    }
}

function Cmd-SetupToken([string]$Component) {
    Assert-ComponentSupported $Component
    Assert-Admin "aegisctl setup-token"
    if ($Component -eq "monitoring") {
        Write-Host "monitoring has no dashboard setup token; use: aegisctl credentials monitoring"
        return
    }
    Require-Docker
    if ($HasAegis -and ($Component -eq "aegis" -or $Component -eq "all")) {
        & docker exec aegis-brain python -m app.admin setup-token
        if ($LASTEXITCODE -ne 0) { Fail "Aegis is not running; start it with: aegisctl start aegis" }
    }
    if ($HasKraken -and ($Component -eq "kraken" -or $Component -eq "all")) {
        & docker exec aegis-kraken python scripts/create_admin.py --setup-token
        if ($LASTEXITCODE -ne 0) { Fail "Kraken is not running; start it with: aegisctl start kraken" }
    }
}

function Cmd-Credentials([string]$Component) {
    Assert-Admin "aegisctl credentials"
    Assert-ComponentSupported $Component
    if ($HasAegis -and ($Component -eq "aegis" -or $Component -eq "all")) {
        $values = Read-EnvPathValues $EnvFile
        $domain = EnvValuesValue $values "AEGIS_DOMAIN" (RegistryValue "Domain" "aegis.local")
        $port = EnvValuesValue $values "AEGIS_UI_PORT" (RegistryValue "UiPort" "3000")
        $public = EnvValuesValue $values "PUBLIC_BASE_URL" "https://$domain"
        $apiKey = EnvValuesValue $values "AEGIS_API_KEY" ""
        $enrollKey = EnvValuesValue $values "AGENT_ENROLL_KEY" ""
        Write-Host "Aegis dashboard: $($public.TrimEnd('/'))/  (local: http://127.0.0.1:$port)"
        Write-Host "Aegis API key: $apiKey"
        Write-Host "Aegis agent enrollment key: $enrollKey"
        Write-Host "Aegis first admin: aegisctl setup-token aegis (no default password)"
    }
    if ($HasKraken -and ($Component -eq "kraken" -or $Component -eq "all")) {
        $values = Read-EnvPathValues $EnvFile
        $krakenPort = EnvValuesValue $values "KRAKEN_PORT_EXTERNAL" "8001"
        $base = EnvValuesValue $values "KRAKEN_PUBLIC_BASE_PATH" ""
        Write-Host "Kraken UI/API: http://127.0.0.1:${krakenPort}$($base.TrimEnd('/'))/"
        Write-Host "Kraken first admin (standalone): aegisctl setup-token kraken"
        Write-Host "Kraken via Aegis SSO: open the Aegis dashboard and choose Kraken"
    }
    if ($HasMonitoring -and ($Component -eq "monitoring" -or $Component -eq "all")) {
        if (-not (Test-Path -LiteralPath $MonitoringEnvFile)) {
            Write-Host "Monitoring Grafana: not configured yet (run: aegisctl start monitoring)"
        } else {
            $m = Read-EnvPathValues $MonitoringEnvFile
            $grafanaPort = EnvValuesValue $m "GRAFANA_PORT_EXTERNAL" "3001"
            $promPort = EnvValuesValue $m "PROM_PORT_EXTERNAL" "9090"
            $alertPort = EnvValuesValue $m "ALERTMANAGER_PORT_EXTERNAL" "9093"
            $bindAddress = EnvValuesValue $m "MONITORING_BIND_ADDRESS" "127.0.0.1"
            $connectHost = Get-ConnectHost $bindAddress
            $grafanaRoot = EnvValuesValue $m "GRAFANA_ROOT_URL" "http://localhost:$grafanaPort"
            $grafanaUser = EnvValuesValue $m "GRAFANA_ADMIN_USER" "admin"
            $grafanaPassword = EnvValuesValue $m "GRAFANA_ADMIN_PASSWORD" "(not set; configure monitoring --grafana-password-file FILE)"
            Write-Host "Monitoring Grafana: $($grafanaRoot.TrimEnd('/'))/  (local: http://${connectHost}:$grafanaPort/)"
            Write-Host "Grafana admin user: $grafanaUser"
            Write-Host "Grafana admin password: $grafanaPassword"
            Write-Host "Prometheus: http://${connectHost}:$promPort/  Alertmanager: http://${connectHost}:$alertPort/"
            Write-Host "Monitoring bind address: $bindAddress"
        }
    }
}

function Get-NormalizedVersion([string]$Value) {
    $normalized = $Value.Trim()
    if ($normalized.StartsWith("v")) { $normalized = $normalized.Substring(1) }
    if ($normalized -notmatch '^\d+\.\d+\.\d+$') {
        UsageError "invalid version: $Value (expected MAJOR.MINOR.PATCH)"
    }
    return $normalized
}

function Get-LatestVersion {
    $headers = @{ "User-Agent" = "aegisctl"; "Accept" = "application/vnd.github+json" }
    try {
        $release = Invoke-RestMethod `
            -Uri "https://api.github.com/repos/$UpdateRepo/releases/latest" `
            -Headers $headers -ErrorAction Stop
    } catch {
        Fail "cannot resolve the latest release: $($_.Exception.Message)"
    }
    if (-not $release -or $release.draft -or $release.prerelease) {
        Fail "the latest release is not a stable published release"
    }
    return (Get-NormalizedVersion ([string]$release.tag_name))
}

function Get-EditionAsset([string]$Version) {
    switch ($Edition) {
        "aegis" { return "aegis-server-$Version-x64.msi" }
        "kraken" { return "kraken-server-$Version-x64.msi" }
        "suite" { return "aegis-suite-$Version-x64.msi" }
    }
}

function Save-UpdateFile([string]$Uri, [string]$Path) {
    try {
        Invoke-WebRequest -Uri $Uri -OutFile $Path -UseBasicParsing -ErrorAction Stop | Out-Null
    } catch {
        Fail "download failed: $Uri ($($_.Exception.Message))"
    }
}

function Get-SidecarHash([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    $first = @(Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue |
        Where-Object { $_.Trim() -ne "" } | Select-Object -First 1)[0]
    if ($first -match '^([0-9A-Fa-f]{64})\s') { return $matches[1].ToLowerInvariant() }
    return ""
}

function Cmd-Update([string[]]$Options) {
    $version = ""
    $from = ""
    $expectedHash = ""
    $check = $false
    $latest = $false
    $allowDowngrade = $false
    $restart = $true
    $yes = $false
    $dryRun = $false

    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch ($Options[$i]) {
            "--version" {
                if ($i + 1 -ge $Options.Count) { UsageError "--version requires a version" }
                $version = $Options[$i + 1]; $i++
            }
            "--from" {
                if ($i + 1 -ge $Options.Count) { UsageError "--from requires a directory, MSI or URL" }
                $from = $Options[$i + 1]; $i++
            }
            "--sha256" {
                if ($i + 1 -ge $Options.Count) { UsageError "--sha256 requires a hash" }
                $expectedHash = $Options[$i + 1]; $i++
            }
            "--check" { $check = $true }
            "--latest" { $latest = $true }
            "--allow-downgrade" { $allowDowngrade = $true }
            "--no-restart" { $restart = $false }
            "--yes" { $yes = $true }
            "--dry-run" { $dryRun = $true }
            "-h" { CommandUsage "update"; return }
            "--help" { CommandUsage "update"; return }
            default { UsageError "unknown update option: $($Options[$i])" }
        }
    }

    if ($version -and $latest) { UsageError "use --version or --latest, not both" }
    if (-not $version) {
        if ($latest) {
            $version = Get-LatestVersion
        } elseif ($from -and (Test-Path -LiteralPath $from) -and -not (Get-Item -LiteralPath $from).PSIsContainer) {
            if ((Split-Path -Leaf $from) -match '-(\d+\.\d+\.\d+)-x64\.msi$') {
                $version = $matches[1]
            }
        } elseif ($from -and $from -match '^https?://.*-(\d+\.\d+\.\d+)-x64\.msi$') {
            $version = $matches[1]
        } elseif ($check) {
            $version = Get-LatestVersion
        }
        if (-not $version) {
            UsageError "specify --version, --latest, or a versioned local MSI with --from"
        }
    }
    $version = Get-NormalizedVersion $version
    $current = Get-NormalizedVersion $AegisctlVersion
    $comparison = ([version]$version).CompareTo([version]$current)

    if ($check) {
        Write-Host "Installed: $Edition $current"
        Write-Host "Target:    $Edition $version"
        if ($comparison -lt 0) { Write-Host "Target is older; use --allow-downgrade and a verified database backup." }
        return
    }
    if ($comparison -lt 0 -and -not $allowDowngrade) {
        Fail "refusing to downgrade from $current to $version without --allow-downgrade and a verified database backup"
    }

    Assert-Admin "aegisctl update"
    $asset = Get-EditionAsset $version
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("aegis-update-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    $artifact = Join-Path $tempRoot $asset
    $sidecar = "$artifact.sha256"
    $fromIsLocal = $false
    $fromUri = ""

    try {
        if ($from) {
            if (Test-Path -LiteralPath $from) {
                $fromIsLocal = $true
                $item = Get-Item -LiteralPath $from
                if ($item.PSIsContainer) {
                    $artifact = Join-Path $item.FullName $asset
                    $sidecar = "$artifact.sha256"
                } else {
                    $artifact = $item.FullName
                    $sidecar = "$artifact.sha256"
                }
                if (-not (Test-Path -LiteralPath $artifact)) {
                    Fail "release asset not found: $artifact"
                }
            } elseif ($from -match '^https?://') {
                if ($from -match '\.msi$') {
                    $fromUri = $from
                    $asset = Split-Path -Leaf ([uri]$from).AbsolutePath
                    $artifact = Join-Path $tempRoot $asset
                    $sidecar = "$artifact.sha256"
                } else {
                    $fromUri = "$($from.TrimEnd('/'))/$asset"
                }
            } else {
                Fail "--from is neither an existing path nor an http(s) URL: $from"
            }
        } else {
            $fromUri = "$($UpdateBaseUrl.TrimEnd('/'))/v$version/$asset"
        }

        if (-not $fromIsLocal) {
            Save-UpdateFile $fromUri $artifact
            Save-UpdateFile "$fromUri.sha256" $sidecar
        }

        $sidecarHash = Get-SidecarHash $sidecar
        if ($expectedHash) {
            if ($expectedHash -notmatch '^[0-9A-Fa-f]{64}$') { UsageError "--sha256 must be 64 hexadecimal characters" }
            $sidecarHash = $expectedHash.ToLowerInvariant()
        }
        if (-not $sidecarHash) {
            Fail "no SHA-256 sidecar found for $asset; pass --sha256 with the published digest"
        }
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifact).Hash.ToLowerInvariant()
        if ($actualHash -ne $sidecarHash) {
            Fail "SHA-256 mismatch for $asset (expected $sidecarHash, got $actualHash)"
        }

        Write-Host "Update: $Edition $current -> $version"
        Write-Host "Asset:  $artifact"
        Write-Host "SHA256: $actualHash"
        if ($dryRun) {
            Write-Host "Dry run: no files changed."
            return
        }
        if (-not $yes) {
            $answer = Read-Host "Install this MSI and restart the stack? [y/N]"
            if ($answer -notmatch '^(?i)y(es)?$') {
                Write-Host "Update cancelled."
                return
            }
        }

        $msiArgs = @("/i", "`"$artifact`"", "/qn", "/norestart")
        if ($HasAegis) {
            $domain = EnvValue "AEGIS_DOMAIN" (RegistryValue "Domain" "aegis.local")
            $email = EnvValue "ACME_EMAIL" (RegistryValue "Email" "internal")
            $port = EnvValue "AEGIS_UI_PORT" (RegistryValue "UiPort" "3000")
            $msiArgs += @("AEGIS_DOMAIN=$domain", "ACME_EMAIL=$email", "AEGIS_UI_PORT=$port")
        }
        $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
        if ($process.ExitCode -ne 0) {
            Fail "MSI update failed (msiexec exit $($process.ExitCode)); previous files remain"
        }
        if ($restart) {
            $newAegisctl = Join-Path $ServerRoot "bin\aegisctl.ps1"
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $newAegisctl restart
            if ($LASTEXITCODE -ne 0) { Fail "update installed, but restart failed; run aegisctl restart" }
        } else {
            Write-Host "Update installed. Apply with: aegisctl restart"
        }
        Write-Host "Updated $Edition to $version." -ForegroundColor Green
    } finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Cmd-Version {
    Write-Host "aegisctl $AegisctlVersion"
    Write-Host "server package: $Edition $AegisctlVersion (Windows)"
    if (Test-Path -LiteralPath $EnvFile) {
        Write-Host "configuration: $EnvFile"
    }
}

function Main([string[]]$Arguments) {
    $argv = @($Arguments)
    if ($argv.Count -eq 0) { Usage; return }

    $command = $argv[0]
    $argv = @($argv | Select-Object -Skip 1)
    $component = "all"

    if ($command -in @("aegis", "kraken", "monitoring", "all")) {
        $component = $command
        if ($argv.Count -gt 0) {
            $command = $argv[0]
            $argv = @($argv | Select-Object -Skip 1)
        } else {
            $command = "status"
        }
    }

    if ($command -in @("start", "stop", "restart", "status", "ps", "url", "credentials", "setup-token")) {
        if ($argv.Count -gt 0) {
            if ($argv[0] -in @("aegis", "kraken", "monitoring", "all")) {
                $component = $argv[0]
                $argv = @($argv | Select-Object -Skip 1)
            } elseif ($argv[0] -in @("-h", "--help")) {
                CommandUsage $command
                return
            } elseif ($argv[0] -like "--*" -and $command -eq "start") {
                # start parses --wait/--no-wait/--timeout itself.
            } else {
                UsageError "unknown component: $($argv[0]) (use aegis, kraken, monitoring, or all)"
            }
        }
    }

    if ($command -eq "update") {
        if ($component -ne "all") {
            UsageError "aegisctl update updates the installed edition; do not pass a component"
        }
        Cmd-Update $argv
        return
    }

    if ($command -in @("configure", "config", "setup")) {
        if ($component -eq "all" -and $argv.Count -gt 0) {
            if ($argv[0] -in @("-h", "--help")) { CommandUsage "configure"; return }
            if ($argv[0] -in @("aegis", "kraken", "monitoring", "all")) {
                $component = $argv[0]
                $argv = @($argv | Select-Object -Skip 1)
            }
        }
    }

    if ($command -eq "logs") {
        if ($argv.Count -gt 0 -and $argv[0] -in @("aegis", "kraken", "monitoring", "all")) {
            $component = $argv[0]
            $argv = @($argv | Select-Object -Skip 1)
        } elseif ($argv.Count -gt 0 -and $argv[0] -in @("-h", "--help")) {
            CommandUsage logs
            return
        }
        Cmd-Logs $component $argv
        return
    }

    switch ($command) {
        "help" {
            if ($argv.Count -gt 0) { CommandUsage $argv[0] } else { Usage }
        }
        "-h" { Usage }
        "--help" { Usage }
        "version" { Cmd-Version }
        "--version" { Cmd-Version }
        "start" { Cmd-Start $component @($argv) }
        "stop" { Cmd-Stop $component }
        "restart" { Cmd-Restart $component }
        "status" { Cmd-Status $component }
        "ps" { Cmd-Ps $component }
        "url" { Cmd-Url $component }
        "doctor" { exit (Cmd-Doctor) }
        "configure" { Cmd-Configure $component $argv }
        "config" { Cmd-Configure $component $argv }
        "setup" { Cmd-Configure $component $argv }
        "credentials" { Cmd-Credentials $component }
        "setup-token" { Cmd-SetupToken $component }
        default {
            UsageError "unknown command: $command"
        }
    }
}

try {
    Main -Arguments $args
} catch {
    Write-Host "aegisctl: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
