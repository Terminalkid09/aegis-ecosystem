param(
    [Parameter(Mandatory = $false)][switch]$Elevated,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Helper,
    [Parameter(Mandatory = $true)][string]$Traffic,
    [Parameter(Mandatory = $true)][string]$GoExe,
    [Parameter(Mandatory = $true)][string]$PythonExe,
    [Parameter(Mandatory = $true)][string]$WorkRoot
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $Elevated) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $arguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath,
        '-Elevated',
        '-OutDir', $OutDir,
        '-Helper', $Helper,
        '-Traffic', $Traffic,
        '-GoExe', $GoExe,
        '-PythonExe', $PythonExe,
        '-WorkRoot', $WorkRoot
    )
    $startedAt = (Get-Date).ToUniversalTime().ToString('o')
    $quoted = foreach ($item in $arguments) {
        if ($item -match '[\s"]') { '"' + ($item -replace '"', '\"') + '"' } else { $item }
    }
    $argumentLine = $quoted -join ' '
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argumentLine -PassThru -Wait
        $code = $proc.ExitCode
    } catch {
        $result = [ordered]@{
            elevated_run = $false
            failure = "UAC/elevation failed: $($_.Exception.Message)"
            started_at_utc = $startedAt
        }
        $result | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $OutDir 'result.json')
        exit 3
    }
    exit $code
}

# Elevated branch: capture Kernel-Network ETW events while loopback traffic
# runs, then feed the raw JSONL through the real ETWLineConsumer test.
$logPath = Join-Path $OutDir 'elevated.log'
$jsonlPath = Join-Path $OutDir 'etw-live.jsonl'
$helperErrPath = Join-Path $OutDir 'helper.stderr.log'
$goLogPath = Join-Path $OutDir 'go-test.log'
$resultPath = Join-Path $OutDir 'result.json'
$startedAt = (Get-Date).ToUniversalTime().ToString('o')
$sessionName = 'AegisFlowLive' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$summary = [ordered]@{
    elevated_run = $true
    is_admin = (Test-Admin)
    started_at_utc = $startedAt
    host = [ordered]@{
        computer = $env:COMPUTERNAME
        user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        os = [System.Environment]::OSVersion.VersionString
        ps_version = $PSVersionTable.PSVersion.ToString()
    }
    helper = [ordered]@{
        path = $Helper
        session = $sessionName
        sha256 = (Get-FileHash -Algorithm SHA256 -Path $Helper).Hash.ToLowerInvariant()
        bytes = (Get-Item -Path $Helper).Length
    }
}
$helperProc = $null
$exitCode = 1
try {
    $goVersion = & $GoExe version 2>&1 | Out-String
    $pythonVersion = & $PythonExe --version 2>&1 | Out-String
    $summary.toolchain = [ordered]@{
        go = $goVersion.Trim()
        python = $pythonVersion.Trim()
        helper_build = 'MinGW gcc -O2 -Wall -Wextra'
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $jsonlPath, $helperErrPath, $goLogPath
    $helperProc = Start-Process -FilePath $Helper -ArgumentList @('--session', $sessionName) `
        -RedirectStandardOutput $jsonlPath -RedirectStandardError $helperErrPath `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 1500
    if ($helperProc.HasExited) {
        $helperErr = if (Test-Path $helperErrPath) { Get-Content -Raw -Path $helperErrPath } else { '' }
        throw "helper exited early (code $($helperProc.ExitCode)): $helperErr"
    }
    $trafficOut = & $PythonExe $Traffic 2>&1 | Out-String
    $summary.traffic = ($trafficOut.Trim() | ConvertFrom-Json)
    Start-Sleep -Milliseconds 1500
    if (-not $helperProc.HasExited) {
        Stop-Process -Id $helperProc.Id -Force
        $helperProc.WaitForExit(5000) | Out-Null
    }
    Start-Sleep -Milliseconds 500
    $jsonlInfo = Get-Item -Path $jsonlPath
    $lines = Get-Content -Path $jsonlPath
    $netData = @($lines | Where-Object { $_ -match '"event_type":"NETWORK_DATA"' })
    $ids = @{}
    foreach ($line in $netData) {
        if ($line -match '"etw_id":(\d+)') {
            $id = $Matches[1]
            if ($ids.ContainsKey($id)) { $ids[$id] = $ids[$id] + 1 } else { $ids[$id] = 1 }
        }
    }
    $summary.helper_capture = [ordered]@{
        jsonl_bytes = $jsonlInfo.Length
        total_lines = $lines.Count
        network_data_lines = $netData.Count
        etw_id_counts = $ids
    }
    $helperErr = if (Test-Path $helperErrPath) { Get-Content -Raw -Path $helperErrPath } else { '' }
    $summary.helper.stderr_tail = $helperErr.Substring([Math]::Max(0, $helperErr.Length - 1000))

    $env:AEGIS_ETW_LIVE_FILE = $jsonlPath
    Push-Location (Join-Path $WorkRoot 'aegis-agent')
    try {
        $goOutput = & $GoExe test ./internal/flow -run '^TestETWLiveHelperFileMapping$' -count=1 -v 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
        $goOutput | Set-Content -Encoding UTF8 $goLogPath
        $summary.go_test = [ordered]@{
            command = "AEGIS_ETW_LIVE_FILE=$jsonlPath go test ./internal/flow -run '^TestETWLiveHelperFileMapping$' -count=1 -v"
            exit_code = $exitCode
            output_tail = $goOutput.Substring([Math]::Max(0, $goOutput.Length - 4000))
        }
    } finally {
        Pop-Location
    }
} catch {
    $summary.failure = $_.Exception.Message
    $summary.helper.stderr_tail = if (Test-Path $helperErrPath) { Get-Content -Raw -Path $helperErrPath } else { '' }
    $exitCode = 1
} finally {
    if ($helperProc -and -not $helperProc.HasExited) {
        Stop-Process -Id $helperProc.Id -Force -ErrorAction SilentlyContinue
    }
    $summary.finished_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    $summary.exit_code = $exitCode
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 $resultPath
    $summary | ConvertTo-Json -Depth 8 | Add-Content -Encoding UTF8 $logPath
}
exit $exitCode
