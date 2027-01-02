#requires -Version 5.1
<#
.SYNOPSIS
  Elevated ETW kernel process/network capture on a private session for the
  operational corpus.

.DESCRIPTION
  Runs the repository's aegis-etw helper with --session AegisCorpusCapture so
  it never touches the live AegisAgent session (AegisKernelProcess). Writes
  real v2 schema JSONL locally under .tmp; stops by itself after -Hours and
  always closes only its own session.
#>
[CmdletBinding()]
param(
    [double] $Hours = 24,
    [int]    $PollSeconds = 10,
    [string] $SessionName = "AegisCorpusCapture",
    [string] $OutputRoot = "",
    [string] $HelperPath = "",
    [string] $StopFile = ""
)

$ErrorActionPreference = "Stop"
if ($SessionName -eq "AegisKernelProcess") {
    throw "Refusing to use the live agent session name AegisKernelProcess."
}
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputRoot) { $OutputRoot = Join-Path $repoRoot ".tmp\operational-corpus\raw" }
if (-not $HelperPath) { $HelperPath = Join-Path $repoRoot ".tmp\operational-corpus\bin\aegis-etw.exe" }
if (-not $StopFile) { $StopFile = Join-Path $OutputRoot "etw.stop" }
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null

if (-not (Test-Path -LiteralPath $HelperPath)) {
    throw "ETW helper not found: $HelperPath"
}

$eventsPath = Join-Path $OutputRoot "etw-events.jsonl"
$stderrPath = Join-Path $OutputRoot "etw-stderr.log"
$metaPath = Join-Path $OutputRoot "etw-meta.json"
$statusPath = Join-Path $OutputRoot "etw-status.json"
if ((Test-Path -LiteralPath $eventsPath) -and ((Get-Item -LiteralPath $eventsPath).Length -gt 0)) {
    throw "Existing etw-events.jsonl is not empty; remove or archive it before a new capture."
}

function Write-JsonFile {
    param([string] $Path, [object] $Value)
    $json = $Value | ConvertTo-Json -Depth 6
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

$hash = (Get-FileHash -LiteralPath $HelperPath -Algorithm SHA256).Hash.ToLowerInvariant()
$started = [DateTime]::UtcNow
$ends = $started.AddHours($Hours)
$captureId = "windows-etw-" + $started.ToString("yyyyMMddTHHmmssZ")

$meta = [ordered]@{
    capture_id = $captureId
    schema = "aegis.operational.etw.v2"
    host = $env:COMPUTERNAME
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    started_utc = $started.ToString("o")
    planned_end_utc = $ends.ToString("o")
    hours = $Hours
    session = $SessionName
    helper = "aegis-etw.exe"
    helper_sha256 = $hash
    event_file = "etw-events.jsonl"
    stderr_file = "etw-stderr.log"
    note = "Private ETW session capture; raw local only, redact before commit."
}
Write-JsonFile -Path $metaPath -Value $meta

# Stop only our private session if a previous run left it behind, then give
# the ETW subsystem time to release the name before starting the helper.
try { & logman stop $SessionName -ets 2>$null | Out-Null } catch { }
Start-Sleep -Milliseconds 800
$proc = Start-Process -FilePath $HelperPath `
    -ArgumentList @("--session", $SessionName) `
    -RedirectStandardOutput $eventsPath `
    -RedirectStandardError $stderrPath `
    -WindowStyle Hidden -PassThru

$reason = "completed"
try {
    Start-Sleep -Seconds 2
    if ($proc.HasExited) {
        $err = ""
        try { $err = (Get-Content -LiteralPath $stderrPath -Raw -ErrorAction SilentlyContinue) } catch { }
        throw "ETW helper exited early with code $($proc.ExitCode): $err"
    }
    while ($true) {
        $now = [DateTime]::UtcNow
        $proc.Refresh()
        $stopped = $proc.HasExited
        $stopFileSeen = Test-Path -LiteralPath $StopFile
        $running = (-not $stopped) -and ($now -lt $ends) -and (-not $stopFileSeen)
        $bytes = 0
        try { $bytes = (Get-Item -LiteralPath $eventsPath).Length } catch { }
        $errTail = ""
        try {
            if (Test-Path -LiteralPath $stderrPath) {
                $lines = [System.IO.File]::ReadAllLines($stderrPath)
                $tail = @($lines | Select-Object -Last 5 | ForEach-Object { [string]$_ })
                $errTail = (($tail -join " | "))
                if ($errTail.Length -gt 1000) { $errTail = $errTail.Substring(0, 1000) }
            }
        } catch { }
        $status = [ordered]@{
            capture_id = $captureId
            pid = $proc.Id
            session = $SessionName
            started_utc = $started.ToString("o")
            planned_end_utc = $ends.ToString("o")
            last_poll_utc = $now.ToString("o")
            running = $running
            helper_exited = $stopped
            event_bytes = [int64]$bytes
            stderr_tail = $errTail
        }
        Write-JsonFile -Path $statusPath -Value $status
        if ($stopped) { $reason = "helper-exited"; break }
        if (-not $running) {
            if ($stopFileSeen) { $reason = "stop-file" } else { $reason = "duration-complete" }
            break
        }
        $remaining = ($ends - [DateTime]::UtcNow).TotalSeconds
        $sleep = [Math]::Min([double]$PollSeconds, [Math]::Max(1.0, $remaining))
        Start-Sleep -Seconds ([int][Math]::Ceiling($sleep))
    }
} catch {
    $reason = "error: " + [string]$_.Exception.Message
    throw
} finally {
    try {
        if ($proc -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            try { Wait-Process -Id $proc.Id -Timeout 5 -ErrorAction SilentlyContinue } catch { }
        }
    } catch { }
    try { & logman stop $SessionName -ets 2>$null | Out-Null } catch { }
    $ended = [DateTime]::UtcNow
    $bytes = 0
    try { $bytes = (Get-Item -LiteralPath $eventsPath).Length } catch { }
    $final = [ordered]@{
        capture_id = $captureId
        pid = if ($proc) { $proc.Id } else { 0 }
        session = $SessionName
        started_utc = $started.ToString("o")
        ended_utc = $ended.ToString("o")
        planned_end_utc = $ends.ToString("o")
        last_poll_utc = $ended.ToString("o")
        running = $false
        reason = $reason
        event_bytes = [int64]$bytes
        session_closed = $true
    }
    try { Write-JsonFile -Path $statusPath -Value $final } catch { }
}
