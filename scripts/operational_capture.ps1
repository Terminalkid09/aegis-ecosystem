#requires -Version 5.1
<#
.SYNOPSIS
  Local, bounded Windows Event Log capture for an operational detection corpus.

.DESCRIPTION
  Runs elevated (Security log access needs it), follows selected Windows Event
  channels by EventRecordID, and writes raw records to a local .tmp file. The
  raw file is never committed: scripts/build_operational_corpus.py redacts and
  labels it into the repository corpus.

  No network calls, no service install, no audit-policy changes. The script
  stops by itself after -Hours or when -StopFile exists.
#>
[CmdletBinding()]
param(
    [double] $Hours = 24,
    [int]    $PollSeconds = 30,
    [string] $OutputRoot = "",
    [string[]] $Channels = @(
        "Security",
        "System",
        "Application",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-TaskScheduler/Operational"
    ),
    [int]    $MaxEventsPerPoll = 20000,
    [string] $StopFile = "",
    [switch] $Once
)

$ErrorActionPreference = "Stop"

if (-not $OutputRoot) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $OutputRoot = Join-Path $repoRoot ".tmp\operational-corpus\raw"
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null

$eventsPath = Join-Path $OutputRoot "windows-events.jsonl"
$metaPath = Join-Path $OutputRoot "capture-meta.json"
$statePath = Join-Path $OutputRoot "capture-state.json"
$statusPath = Join-Path $OutputRoot "capture-status.json"
$lockPath = Join-Path $OutputRoot "capture.lock"
if (-not $StopFile) { $StopFile = Join-Path $OutputRoot "capture.stop" }

if (Test-Path -LiteralPath $lockPath) {
    $oldPid = 0
    try { $oldPid = [int](Get-Content -LiteralPath $lockPath -Raw).Trim() } catch { }
    if ($oldPid -gt 0) {
        $oldProc = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
        if ($oldProc) {
            throw "Capture worker is already running (pid $oldPid)."
        }
    }
    Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
}

$started = [DateTime]::UtcNow
$ends = if ($Once) { $started } else { $started.AddHours($Hours) }
$captureId = "windows-laptop-" + $started.ToString("yyyyMMddTHHmmssZ")

function Write-JsonFile {
    param([string] $Path, [object] $Value)
    $json = $Value | ConvertTo-Json -Depth 8
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Get-ChannelMaxRecordId {
    param([string] $Channel)
    try {
        $ev = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction Stop
        if ($ev) { return [int64]$ev.RecordId }
        return [int64]0
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg -match "No events were found|Nessun evento|Impossibile trovare eventi") { return [int64]0 }
        throw
    }
}

function Convert-EventRecord {
    param([object] $Event, [string] $Channel)
    $data = [ordered]@{}
    $unnamed = New-Object System.Collections.Generic.List[string]
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($node in $xml.Event.EventData.Data) {
            if ($null -eq $node) { continue }
            $text = [string]$node.'#text'
            if ($text.Length -gt 131072) { $text = $text.Substring(0, 131072) }
            if ($node.Name) {
                $key = [string]$node.Name
                if ($data.Contains($key)) {
                    $i = 2
                    while ($data.Contains("$key#$i")) { $i++ }
                    $key = "$key#$i"
                }
                $data[$key] = $text
            } elseif ($text) {
                $unnamed.Add($text)
            }
        }
        if ($unnamed.Count -gt 0) { $data["_unnamed"] = @($unnamed) }
    } catch { }

    $message = ""
    try {
        $message = [string]$Event.Message
        if ($message.Length -gt 32768) { $message = $message.Substring(0, 32768) }
    } catch { }

    return [ordered]@{
        Id          = [int]$Event.Id
        Level       = $Event.Level
        Provider    = [string]$Event.ProviderName
        Channel     = $Channel
        Computer    = [string]$Event.MachineName
        TimeCreated = $Event.TimeCreated.ToUniversalTime().ToString("o")
        RecordId    = [int64]$Event.RecordId
        Message     = $message
        EventData   = $data
    }
}

$auditPolicy = ""
try {
    $auditPolicy = (auditpol /get /category:* 2>&1 | Out-String)
} catch { }

$channelInfo = @()
foreach ($ch in $Channels) {
    try {
        $log = Get-WinEvent -ListLog $ch -ErrorAction Stop
        $channelInfo += [ordered]@{
            channel = $ch; enabled = [bool]$log.IsEnabled; records = [int64]$log.RecordCount
        }
    } catch {
        $channelInfo += [ordered]@{ channel = $ch; enabled = $false; records = 0; error = [string]$_.Exception.Message }
    }
}

$meta = [ordered]@{
    capture_id = $captureId
    schema = "aegis.operational.windows_event_log.v1"
    host = $env:COMPUTERNAME
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    started_utc = $started.ToString("o")
    planned_end_utc = $ends.ToString("o")
    hours = $Hours
    poll_seconds = $PollSeconds
    channels = $channels
    channel_inventory = $channelInfo
    audit_policy = $auditPolicy
    event_file = "windows-events.jsonl"
    note = "Raw local capture only; redact and label before committing a corpus."
}
if (-not (Test-Path -LiteralPath $eventsPath)) {
    Write-JsonFile -Path $metaPath -Value $meta
}

$state = [ordered]@{
    capture_id = $captureId
    started_utc = $started.ToString("o")
    channels = [ordered]@{}
    total_events = 0
    truncated_polls = 0
}
foreach ($ch in $Channels) {
    $last = [int64]0
    $err = ""
    try { $last = Get-ChannelMaxRecordId -Channel $ch } catch { $err = [string]$_.Exception.Message }
    $state.channels[$ch] = [ordered]@{
        last_record_id = $last
        collected = 0
        errors = if ($err) { @($err) } else { @() }
    }
}
Write-JsonFile -Path $statePath -Value $state

$writer = New-Object System.IO.StreamWriter($eventsPath, $true, (New-Object System.Text.UTF8Encoding($false)))
$writer.AutoFlush = $true
Set-Content -LiteralPath $lockPath -Value ([string]$PID) -Encoding ASCII

$reason = "completed"
try {
    while ($true) {
        $pollStarted = [DateTime]::UtcNow
        $pollErrors = @()

        foreach ($ch in $Channels) {
            $entry = $state.channels[$ch]
            $last = [int64]$entry.last_record_id
            $collected = 0
            try {
                $currentMax = Get-ChannelMaxRecordId -Channel $ch
                if ($currentMax -lt $last) {
                    $last = [int64]0
                    $entry.errors = @("log reset detected at " + $pollStarted.ToString("o"))
                }
                elseif ($currentMax -eq $last) {
                    $entry.errors = @()
                    continue
                }

                $processed = 0
                while ($last -lt $currentMax -and $processed -lt $MaxEventsPerPoll) {
                    $upper = [Math]::Min($last + 2000, $currentMax)
                    $xpath = "*[System[EventRecordID > $last and EventRecordID <= $upper]]"
                    $batch = @(Get-WinEvent -LogName $ch -FilterXPath $xpath -ErrorAction Stop | Sort-Object RecordId)
                    if ($batch.Count -eq 0) { break }
                    foreach ($ev in $batch) {
                        $record = Convert-EventRecord -Event $ev -Channel $ch
                        $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 6))
                        $last = [int64]$ev.RecordId
                        $collected++
                        $processed++
                        if ($processed -ge $MaxEventsPerPoll) { break }
                    }
                }
                if ($processed -ge $MaxEventsPerPoll -and $last -lt $currentMax) {
                    $state.truncated_polls = [int]$state.truncated_polls + 1
                    $ping = "backlog capped at $MaxEventsPerPoll events in poll " + $pollStarted.ToString("o")
                    $entry.errors = @($ping) + @($entry.errors | Select-Object -First 4)
                } else {
                    $entry.errors = @()
                }
            } catch {
                $msg = [string]$_.Exception.Message
                if ($msg -notmatch "No events were found|Nessun evento|Impossibile trovare eventi") {
                    $pollErrors += "$ch`: $msg"
                    $entry.errors = @("$($pollStarted.ToString('o')): $msg") + @($entry.errors | Select-Object -First 4)
                }
            }
            $entry.last_record_id = $last
            $entry.collected = [int64]$entry.collected + $collected
            $state.total_events = [int64]$state.total_events + $collected
        }

        $now = [DateTime]::UtcNow
        $running = ($now -lt $ends) -and (-not (Test-Path -LiteralPath $StopFile))
        $status = [ordered]@{
            capture_id = $captureId
            pid = $PID
            started_utc = $started.ToString("o")
            planned_end_utc = $ends.ToString("o")
            last_poll_utc = $now.ToString("o")
            running = $running
            total_events = [int64]$state.total_events
            channels = $state.channels
            poll_errors = $pollErrors
        }
        Write-JsonFile -Path $statePath -Value $state
        Write-JsonFile -Path $statusPath -Value $status

        if ($Once) { $reason = "once"; break }
        if (-not $running) {
            if (Test-Path -LiteralPath $StopFile) { $reason = "stop-file" }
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
    try { $writer.Flush(); $writer.Close() } catch { }
    $ended = [DateTime]::UtcNow
    $final = [ordered]@{
        capture_id = $captureId
        pid = $PID
        started_utc = $started.ToString("o")
        ended_utc = $ended.ToString("o")
        planned_end_utc = $ends.ToString("o")
        last_poll_utc = $ended.ToString("o")
        running = $false
        reason = $reason
        total_events = [int64]$state.total_events
        truncated_polls = [int64]$state.truncated_polls
        channels = $state.channels
    }
    try { Write-JsonFile -Path $statePath -Value $state } catch { }
    try { Write-JsonFile -Path $statusPath -Value $final } catch { }
    Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
}
