# Administrative-extraction smoke test for the built Windows server MSIs.
# It does not install services or start Docker; it extracts each MSI with
# msiexec /a and runs the installed aegisctl/configure-server pair against a
# temporary AEGIS_DATA_DIR so it cannot modify C:\ProgramData\Aegis.
#
# Run after building the MSIs:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_msi_admin.ps1

param(
    [string]$DistDir = "dist",
    [string]$Version = "5.0.0",
    [switch]$KeepTemp
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$dist = Join-Path $repo $DistDir
$temp = Join-Path ([IO.Path]::GetTempPath()) ("aegis-msi-admin-" + [guid]::NewGuid().ToString("N"))

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS $Message"
}

function Read-EnvFile([string]$Path) {
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $values[$matches[1]] = $matches[2] }
    }
    return $values
}

function Invoke-InstalledCli([string]$CliPath, [string[]]$CliArgs) {
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CliPath @CliArgs 2>&1 | Out-String
    return [pscustomobject]@{ Output = $output; Code = $LASTEXITCODE }
}

$editions = @(
    @{ Name = "aegis"; Stem = "aegis-server"; Registry = "Server" },
    @{ Name = "kraken"; Stem = "kraken-server"; Registry = "Kraken" },
    @{ Name = "suite"; Stem = "aegis-suite"; Registry = "Suite" }
)

try {
    New-Item -ItemType Directory -Path $temp -Force | Out-Null
    foreach ($edition in $editions) {
        $name = $edition.Name
        $msi = Join-Path $dist ("{0}-{1}-x64.msi" -f $edition.Stem, $Version)
        Assert-True (Test-Path -LiteralPath $msi) "MSI exists: $msi"
        $target = Join-Path $temp "$name-admin"
        $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList @(
            "/a", "`"$msi`"", "/qn", "TARGETDIR=`"$target`""
        ) -Wait -PassThru
        Assert-True ($proc.ExitCode -eq 0) "msiexec /a $name exit 0"

        $installed = @(Get-ChildItem -LiteralPath $target -Recurse -Filter "aegisctl.ps1" -File)
        Assert-True ($installed.Count -ge 1) "$name aegisctl.ps1 extracted"
        $cli = $installed[0].FullName
        $root = Split-Path -Parent (Split-Path -Parent $cli)
        $data = Join-Path $target "data"
        $env:AEGIS_SERVER_ROOT = $root
        $env:AEGIS_DATA_DIR = $data

        $help = Invoke-InstalledCli $cli @("--help")
        Assert-True ($help.Code -eq 0 -and $help.Output -match "credentials" -and $help.Output -match "setup-token") "$name help lists credentials/setup-token"
        $ver = Invoke-InstalledCli $cli @("version")
        Assert-True ($ver.Code -eq 0 -and $ver.Output -match [regex]::Escape($Version)) "$name version reports $Version"

        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $testCli = $cli
        if (-not $isAdmin) {
            # The real configure commands require elevation and write an ACL. In a
            # non-elevated test session run a copy of the extracted scripts with
            # only those two guards disabled, so the installed payload and its
            # configure logic are still exercised against a temp data dir.
            $patchDir = Join-Path $target "patched-bin"
            New-Item -ItemType Directory -Path $patchDir -Force | Out-Null
            $utf8 = New-Object System.Text.UTF8Encoding($false)
            $cliText = [IO.File]::ReadAllText($cli)
            $cliText = $cliText -replace '(?s)function Assert-Admin\(\[string\]\$Action\) \{.*?\r?\n\}', 'function Assert-Admin([string]$Action) { }'
            $cliText = $cliText -replace '(?s)function Set-PrivateAclPath\(\[string\]\$Path\) \{.*?\r?\n\}', 'function Set-PrivateAclPath([string]$Path) { }'
            $testCli = Join-Path $patchDir "aegisctl.ps1"
            [IO.File]::WriteAllText($testCli, $cliText, $utf8)
            $cfgSrc = Join-Path (Split-Path -Parent $cli) "configure-server.ps1"
            $cfgText = [IO.File]::ReadAllText($cfgSrc)
            $cfgText = $cfgText -replace '(?s)function Set-PrivateAcl\(\[string\]\$Path\) \{.*?\r?\n\}', 'function Set-PrivateAcl([string]$Path) { }'
            [IO.File]::WriteAllText((Join-Path $patchDir "configure-server.ps1"), $cfgText, $utf8)
            Write-Host "NOTE: non-elevated session; $name configure checks use a copy with elevation/ACL guards disabled"
        }

        if ($name -eq "aegis") {
            $cfg = Invoke-InstalledCli $testCli @("configure", "--domain", "aegis.lab", "--email", "ops@aegis.lab", "--port", "3997")
            Assert-True ($cfg.Code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "server.env"))) "$name configure wrote server.env (exit $($cfg.Code)): $($cfg.Output)"
            $url = Invoke-InstalledCli $cli @("url", "aegis")
            Assert-True ($url.Code -eq 0 -and $url.Output -match "3997") "$name url uses configured port"
        } elseif ($name -eq "kraken") {
            $show = Invoke-InstalledCli $testCli @("configure")
            Assert-True ($show.Code -eq 0 -and $show.Output -match "Kraken port: 8001" -and -not (Test-Path -LiteralPath (Join-Path $data "kraken.env"))) "$name configure without options is read-only before first setup"
            $kr = Invoke-InstalledCli $testCli @("configure", "kraken", "--cape-url", "https://cape.lab.example", "--cape-machine", "win11", "--detonation-timeout", "180")
            Assert-True ($kr.Code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "kraken.env"))) "$name configure kraken --cape-url wrote kraken.env (exit $($kr.Code)): $($kr.Output)"
            $envValues = Read-EnvFile (Join-Path $data "kraken.env")
            Assert-True ($envValues["KRAKEN_CAPE_URL"] -eq "https://cape.lab.example") "$name kraken.env has CAPE URL"
            Assert-True ($envValues["KRAKEN_CAPE_MACHINE"] -eq "win11") "$name kraken.env has CAPE machine"
            Assert-True ($envValues["KRAKEN_DETONATION_TIMEOUT_S"] -eq "180") "$name kraken.env has detonation timeout"
        } else {
            $cfg = Invoke-InstalledCli $testCli @("configure", "--domain", "aegis.lab", "--email", "ops@aegis.lab", "--port", "3998")
            Assert-True ($cfg.Code -eq 0 -and (Test-Path -LiteralPath (Join-Path $data "server.env"))) "$name configure wrote server.env (exit $($cfg.Code)): $($cfg.Output)"
            Assert-True (Test-Path -LiteralPath (Join-Path $data "monitoring.env")) "$name configure wrote monitoring.env"
            $mon = Read-EnvFile (Join-Path $data "monitoring.env")
            Assert-True ($mon["MONITORING_BIND_ADDRESS"] -eq "127.0.0.1") "$name monitoring.env default bind is loopback"
            Assert-True ($mon["GRAFANA_ROOT_URL"] -eq "http://localhost:3001") "$name monitoring.env default Grafana URL"
            Assert-True ($mon["GRAFANA_ADMIN_PASSWORD"].Length -ge 32) "$name monitoring.env has generated Grafana password"
            $monCfg = Invoke-InstalledCli $testCli @("configure", "monitoring", "--bind-address", "10.8.0.5", "--grafana-url", "https://monitoring.lab", "--grafana-port", "3443")
            Assert-True ($monCfg.Code -eq 0) "$name configure monitoring updates settings"
            $mon = Read-EnvFile (Join-Path $data "monitoring.env")
            Assert-True ($mon["MONITORING_BIND_ADDRESS"] -eq "10.8.0.5") "$name monitoring bind updated"
            Assert-True ($mon["GRAFANA_ROOT_URL"] -eq "https://monitoring.lab") "$name monitoring Grafana URL updated"
            Assert-True ($mon["GRAFANA_PORT_EXTERNAL"] -eq "3443") "$name monitoring Grafana port updated"
            $creds = Invoke-InstalledCli $testCli @("credentials", "monitoring")
            Assert-True ($creds.Code -eq 0 -and $creds.Output -match [regex]::Escape($mon["GRAFANA_ADMIN_PASSWORD"])) "$name credentials monitoring prints Grafana password"
            Assert-True (-not ($creds.Output -match "CAPE_TOKEN|INGEST_SECRET|SSO_SECRET|JWT")) "$name credentials monitoring does not print secrets"
            $show = Invoke-InstalledCli $testCli @("configure", "monitoring")
            Assert-True ($show.Code -eq 0 -and $show.Output -match "10\.8\.0\.5" -and -not ($show.Output -match [regex]::Escape($mon["GRAFANA_ADMIN_PASSWORD"]))) "$name configure monitoring read-only hides password"
        }
        Write-Host "MSI admin check PASS: $name"
    }
    Write-Host "windows msi admin smoke PASS"
} finally {
    Remove-Item Env:AEGIS_SERVER_ROOT -ErrorAction SilentlyContinue
    Remove-Item Env:AEGIS_DATA_DIR -ErrorAction SilentlyContinue
    if (-not $KeepTemp -and (Test-Path -LiteralPath $temp)) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
