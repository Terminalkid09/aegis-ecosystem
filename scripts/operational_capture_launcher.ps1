#requires -Version 5.1
<#
.SYNOPSIS
  Start operational_capture.ps1 elevated after the operator accepts UAC.

.DESCRIPTION
  Launches the capture worker in a hidden elevated PowerShell process and
  exits. The worker writes its state under .tmp/operational-corpus/raw and
  stops by itself after -Hours.
#>
[CmdletBinding()]
param(
    [double] $Hours = 24,
    [int]    $PollSeconds = 30,
    [string] $OutputRoot = ""
)
$ErrorActionPreference = "Stop"
$worker = Join-Path $PSScriptRoot "operational_capture.ps1"
if (-not (Test-Path -LiteralPath $worker)) { throw "Missing worker: $worker" }
$argList = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-WindowStyle", "Hidden",
    "-File", ("`"" + $worker + "`"")
)
if ($OutputRoot) {
    $argList += @("-OutputRoot", ("`"" + $OutputRoot + "`""))
}
$argList += @("-Hours", ([string]$Hours), "-PollSeconds", ([string]$PollSeconds))
$proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $argList -WindowStyle Hidden -PassThru
Write-Host ("UAC accepted; elevated capture pid=" + $proc.Id + " hours=" + $Hours)
