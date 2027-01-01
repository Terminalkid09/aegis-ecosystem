# Functional smoke test for packaging/windows/server/aegisctl.ps1 and
# configure-server.ps1. It runs against a temporary server root and data
# directory. A copy of the scripts disables only the elevation check and the
# icacls ACL call so the test can run without touching C:\ProgramData\Aegis.
#
# Run:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_cli.ps1

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$temp = Join-Path ([IO.Path]::GetTempPath()) ("aegis-win-cli-" + [guid]::NewGuid().ToString("N"))
$root = Join-Path $temp "root"
$bin = Join-Path $root "bin"
$data = Join-Path $temp "data"
$cliPath = Join-Path $bin "aegisctl.ps1"
$cfgPath = Join-Path $bin "configure-server.ps1"

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS $Message"
}

function Read-TestEnv([string]$Path) {
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $values[$matches[1]] = $matches[2] }
    }
    return $values
}

function Invoke-Cli([string[]]$CliArgs) {
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $cliPath @CliArgs 2>&1 | Out-String
    return [pscustomobject]@{ Output = $output; Code = $LASTEXITCODE }
}

try {
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $root "aegis") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $root "kraken") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $root "monitoring") -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $root "aegis\docker-compose.yml") -Value "services: {}" -Encoding ascii
    Set-Content -LiteralPath (Join-Path $root "kraken\docker-compose.yml") -Value "services: {}" -Encoding ascii
    Set-Content -LiteralPath (Join-Path $root "monitoring\docker-compose.yml") -Value "services: {}" -Encoding ascii

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $cliText = [IO.File]::ReadAllText((Join-Path $repo "packaging\windows\server\aegisctl.ps1"))
    $cliText = $cliText.Replace("__VERSION__", "5.0.0").Replace("__EDITION__", "suite").Replace("__REGISTRY_NAME__", "Suite")
    $cliText = $cliText -replace '(?s)function Assert-Admin\(\[string\]\$Action\) \{.*?\r?\n\}', 'function Assert-Admin([string]$Action) { }'
    $cliText = $cliText -replace '(?s)function Set-PrivateAclPath\(\[string\]\$Path\) \{.*?\r?\n\}', 'function Set-PrivateAclPath([string]$Path) { }'
    [IO.File]::WriteAllText($cliPath, $cliText, $utf8)

    $cfgText = [IO.File]::ReadAllText((Join-Path $repo "packaging\windows\server\configure-server.ps1"))
    $cfgText = $cfgText -replace '(?s)function Set-PrivateAcl\(\[string\]\$Path\) \{.*?\r?\n\}', 'function Set-PrivateAcl([string]$Path) { }'
    [IO.File]::WriteAllText($cfgPath, $cfgText, $utf8)

    $env:AEGIS_SERVER_ROOT = $root
    $env:AEGIS_DATA_DIR = $data

    $help = Invoke-Cli @("--help")
    Assert-True ($help.Code -eq 0 -and $help.Output -match "credentials") "help lists credentials"
    $helpCfg = Invoke-Cli @("help", "configure")
    Assert-True ($helpCfg.Code -eq 0 -and $helpCfg.Output -match "configure monitoring" -and $helpCfg.Output -match "configure kraken") "configure help lists components"
    $helpCred = Invoke-Cli @("help", "credentials")
    Assert-True ($helpCred.Code -eq 0 -and $helpCred.Output -match "Usage: aegisctl credentials") "credentials help is available"
    $helpSetup = Invoke-Cli @("help", "setup-token")
    Assert-True ($helpSetup.Code -eq 0 -and $helpSetup.Output -match "Usage: aegisctl setup-token") "setup-token help is available"

    $init = Invoke-Cli @("configure", "--domain", "soc.example.com", "--email", "ops@example.com", "--port", "3005")
    Assert-True ($init.Code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "server.env"))) "Aegis configure initialized server.env: $($init.Output)"
    Assert-True (Test-Path -LiteralPath (Join-Path $data "monitoring.env")) "Aegis configure initialized monitoring.env"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    $monEnv = Read-TestEnv (Join-Path $data "monitoring.env")
    Assert-True ($serverEnv["AEGIS_UI_PORT"] -eq "3005") "Aegis port written"
    Assert-True ($serverEnv.ContainsKey("KRAKEN_DETONATION_PROVIDER") -and $serverEnv.ContainsKey("KRAKEN_CAPE_URL")) "Kraken detonation keys generated"
    Assert-True ($serverEnv["KRAKEN_DETONATION_PROVIDER"] -eq "native") "Kraken default detonation provider is native"
    Assert-True ($monEnv["MONITORING_BIND_ADDRESS"] -eq "127.0.0.1" -and $monEnv["GRAFANA_ROOT_URL"] -eq "http://localhost:3001") "monitoring defaults generated"

    $showMon = Invoke-Cli @("configure", "monitoring")
    Assert-True ($showMon.Code -eq 0 -and $showMon.Output -match "Monitoring bind address: 127.0.0.1" -and $showMon.Output -match "Grafana URL:  http://localhost:3001/") "monitoring read-only output"

    $passwordFile = Join-Path $temp "grafana-pass.txt"
    Set-Content -LiteralPath $passwordFile -Value "vpn-grafana-password-2026" -Encoding ascii
    $cfgMon = Invoke-Cli @("configure", "monitoring", "--bind-address", "10.8.0.5", "--grafana-port", "3101", "--prometheus-port", "9190", "--alertmanager-port", "9193", "--grafana-url", "https://mon.example.test/", "--retention", "21d", "--grafana-password-file", $passwordFile, "--no-restart")
    Assert-True ($cfgMon.Code -eq 0 -and $cfgMon.Output -match "Configured monitoring: bind 10.8.0.5" -and $cfgMon.Output -match "Warning: monitoring ports are published on 10.8.0.5") "monitoring configure output: $($cfgMon.Output)"
    $monEnv = Read-TestEnv (Join-Path $data "monitoring.env")
    Assert-True ($monEnv["MONITORING_BIND_ADDRESS"] -eq "10.8.0.5") "bind address saved"
    Assert-True ($monEnv["GRAFANA_PORT_EXTERNAL"] -eq "3101" -and $monEnv["PROM_PORT_EXTERNAL"] -eq "9190" -and $monEnv["ALERTMANAGER_PORT_EXTERNAL"] -eq "9193") "monitoring ports saved"
    Assert-True ($monEnv["GRAFANA_ROOT_URL"] -eq "https://mon.example.test" -and $monEnv["PROM_RETENTION_DAYS"] -eq "21d") "Grafana URL and retention saved"
    Assert-True ($monEnv["GRAFANA_ADMIN_PASSWORD"] -eq "vpn-grafana-password-2026") "Grafana password saved"
    $monEnv["KEEP_MONITORING"] = "monitoring-sentinel"
    $monEnv["GRAFANA_ROOT_URL"] = "https://mon.example.test"
    [IO.File]::WriteAllText((Join-Path $data "monitoring.env"), (($monEnv.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "`n") + "`n", $utf8)

    $urlMon = Invoke-Cli @("url", "monitoring")
    Assert-True ($urlMon.Code -eq 0 -and $urlMon.Output -match "Monitoring Grafana: https://mon.example.test/" -and $urlMon.Output -match "published on 10.8.0.5:3101" -and $urlMon.Output -match "http://10.8.0.5:9190/") "monitoring url output: $($urlMon.Output)"

    $readOnlyMon = Invoke-Cli @("monitoring", "configure")
    Assert-True ($readOnlyMon.Code -eq 0 -and $readOnlyMon.Output -match "Grafana URL:  https://mon.example.test/") "component-first configure monitoring read-only"

    $badMon = Invoke-Cli @("configure", "monitoring", "--grafana-port", "70000")
    Assert-True ($badMon.Code -eq 2) "invalid monitoring port exits 2"
    $badBind = Invoke-Cli @("configure", "monitoring", "--bind-address", "not-an-ip")
    Assert-True ($badBind.Code -eq 2) "invalid monitoring bind exits 2"
    $shortPass = Join-Path $temp "short-pass.txt"
    Set-Content -LiteralPath $shortPass -Value "short" -Encoding ascii
    $badPass = Invoke-Cli @("configure", "monitoring", "--grafana-password-file", $shortPass)
    Assert-True ($badPass.Code -eq 2) "short Grafana password exits 2"

    $capeToken = Join-Path $temp "cape.token"
    $detToken = Join-Path $temp "det.token"
    Set-Content -LiteralPath $capeToken -Value "cape+token&value|1" -Encoding ascii
    Set-Content -LiteralPath $detToken -Value "det+token&value|2" -Encoding ascii

    $nativeCfg = Invoke-Cli @("configure", "kraken", "--native", "--no-restart")
    Assert-True ($nativeCfg.Code -eq 0 -and $nativeCfg.Output -match "Detonation: Kraken native \(QEMU/KVM\)") "Kraken native provider configured: $($nativeCfg.Output)"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_DETONATION_ENABLED"] -eq "true" -and $serverEnv["KRAKEN_DETONATION_PROVIDER"] -eq "native") "Kraken native provider stored"

    $cfgKraken = Invoke-Cli @("configure", "kraken", "--port", "8101", "--public-base-path", "/deception/", "--ingest-url", "http://brain.example:8000/", "--cape-url", "https://cape.lab.example/", "--cape-token-file", $capeToken, "--cape-machine", "win10-analysis", "--cape-poll-interval", "6", "--detonation-timeout", "150", "--no-restart")
    Assert-True ($cfgKraken.Code -eq 0 -and $cfgKraken.Output -match "Configured Kraken: port 8101, base path /deception, ingest http://brain.example:8000" -and $cfgKraken.Output -match "Detonation: CAPEv2 https://cape.lab.example \(token set\)") "Kraken configure output: $($cfgKraken.Output)"
    Assert-True ($cfgKraken.Output -notmatch "cape\+token") "Kraken configure does not print token"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_PORT_EXTERNAL"] -eq "8101" -and $serverEnv["KRAKEN_PUBLIC_BASE_PATH"] -eq "/deception" -and $serverEnv["KRAKEN_INGEST_URL"] -eq "http://brain.example:8000") "Kraken endpoint values saved"
    Assert-True ($serverEnv["KRAKEN_DETONATION_ENABLED"] -eq "true" -and $serverEnv["KRAKEN_DETONATION_PROVIDER"] -eq "cape") "Kraken CAPE provider enabled"
    Assert-True ($serverEnv["KRAKEN_CAPE_URL"] -eq "https://cape.lab.example" -and $serverEnv["KRAKEN_CAPE_API_TOKEN"] -eq "cape+token&value|1") "Kraken CAPE URL and token saved"
    Assert-True ($serverEnv["KRAKEN_CAPE_MACHINE"] -eq "win10-analysis" -and $serverEnv["KRAKEN_CAPE_POLL_INTERVAL_S"] -eq "6" -and $serverEnv["KRAKEN_DETONATION_TIMEOUT_S"] -eq "150") "Kraken CAPE options saved"

    $showKraken = Invoke-Cli @("configure", "kraken")
    Assert-True ($showKraken.Code -eq 0 -and $showKraken.Output -match "Detonation: CAPEv2 https://cape.lab.example machine win10-analysis" -and $showKraken.Output -notmatch "cape\+token") "Kraken read-only output hides token"

    # Regenerating server.env for an Aegis setting update must preserve the
    # Kraken and monitoring values written by the component-specific configure.
    $aegisUpdate = Invoke-Cli @("configure", "--domain", "soc.example.com", "--email", "ops@example.com")
    Assert-True ($aegisUpdate.Code -eq 0) "Aegis update succeeds: $($aegisUpdate.Output)"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_PORT_EXTERNAL"] -eq "8101" -and $serverEnv["KRAKEN_PUBLIC_BASE_PATH"] -eq "/deception") "Aegis env regeneration preserves Kraken endpoint"
    Assert-True ($serverEnv["KRAKEN_CAPE_URL"] -eq "https://cape.lab.example" -and $serverEnv["KRAKEN_CAPE_API_TOKEN"] -eq "cape+token&value|1" -and $serverEnv["KRAKEN_DETONATION_ENABLED"] -eq "true") "Aegis env regeneration preserves CAPE settings"
    $monEnv = Read-TestEnv (Join-Path $data "monitoring.env")
    Assert-True ($monEnv["MONITORING_BIND_ADDRESS"] -eq "10.8.0.5" -and $monEnv["GRAFANA_ROOT_URL"] -eq "https://mon.example.test" -and $monEnv["GRAFANA_ADMIN_PASSWORD"] -eq "vpn-grafana-password-2026" -and $monEnv["KEEP_MONITORING"] -eq "monitoring-sentinel") "Aegis env regeneration preserves monitoring settings"

    $rotate = Invoke-Cli @("configure", "kraken", "--cape-url", "https://cape2.lab.example", "--no-restart")
    Assert-True ($rotate.Code -eq 0 -and $rotate.Output -match "cleared the old CAPE token") "changing CAPE URL clears old token"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_CAPE_URL"] -eq "https://cape2.lab.example" -and $serverEnv["KRAKEN_CAPE_API_TOKEN"] -eq "") "old CAPE token cleared"

    $httpDet = Invoke-Cli @("configure", "kraken", "--detonation-url", "https://det.lab.example/", "--detonation-token-file", $detToken, "--no-restart")
    Assert-True ($httpDet.Code -eq 0 -and $httpDet.Output -match "Detonation: HTTP https://det.lab.example \(token set\)") "HTTP detonation configured"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_DETONATION_PROVIDER"] -eq "http" -and $serverEnv["KRAKEN_DETONATION_URL"] -eq "https://det.lab.example" -and $serverEnv["KRAKEN_DETONATION_TOKEN"] -eq "det+token&value|2") "HTTP detonation values saved"

    $disable = Invoke-Cli @("configure", "kraken", "--disable-detonation", "--no-restart")
    Assert-True ($disable.Code -eq 0 -and $disable.Output -match "Detonation: disabled") "detonation disabled"
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($serverEnv["KRAKEN_DETONATION_ENABLED"] -eq "false" -and $serverEnv["KRAKEN_DETONATION_PROVIDER"] -eq "native") "disabled detonation saved"

    $rootBase = Invoke-Cli @("configure", "kraken", "--public-base-path", "/", "--no-restart")
    $serverEnv = Read-TestEnv (Join-Path $data "server.env")
    Assert-True ($rootBase.Code -eq 0 -and $serverEnv["KRAKEN_PUBLIC_BASE_PATH"] -eq "") "public base path / is normalized to empty"

    $badKraken = Invoke-Cli @("configure", "kraken", "--cape-url", "ftp://bad")
    Assert-True ($badKraken.Code -eq 2) "invalid CAPE URL exits 2"
    $badKraken2 = Invoke-Cli @("configure", "kraken", "--disable-cape", "--cape-url", "https://cape.lab.example")
    Assert-True ($badKraken2.Code -eq 2) "conflicting Kraken options exit 2"
    $badKraken3 = Invoke-Cli @("configure", "kraken", "--native", "--cape-url", "https://cape.lab.example")
    Assert-True ($badKraken3.Code -eq 2) "conflicting native and CAPE options exit 2"

    $credentials = Invoke-Cli @("credentials", "all")
    Assert-True ($credentials.Code -eq 0) "credentials all succeeds: $($credentials.Output)"
    Assert-True ($credentials.Output -match "Aegis API key: " -and $credentials.Output -match "Aegis agent enrollment key: " -and $credentials.Output -match "Aegis first admin: aegisctl setup-token aegis") "credentials prints Aegis keys and setup-token hint"
    Assert-True ($credentials.Output -match "Grafana admin password: vpn-grafana-password-2026") "credentials prints Grafana password"
    Assert-True ($credentials.Output -match "Kraken UI/API: http://127.0.0.1:8101/") "credentials prints Kraken URL"
    Assert-True ($credentials.Output -notmatch "POSTGRES_PASSWORD=" -and $credentials.Output -notmatch "JWT_SECRET=" -and $credentials.Output -notmatch "cape\+token") "credentials never prints DB, JWT or detonation tokens"

    Write-Host "windows cli smoke PASS"
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
