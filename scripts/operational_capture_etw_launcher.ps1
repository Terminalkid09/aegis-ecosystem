#requires -Version 5.1
<#
.SYNOPSIS
  Start operational_capture_etw.ps1 elevated after the operator accepts UAC.
#>
[CmdletBinding()]
param(
    [double] $Hours = 24,
    [string] $OutputRoot = "",
    [string] $HelperPath = "",
    [string] $SessionName = "AegisCorpusCapture"
)
$ErrorActionPreference = "Stop"
$worker = Join-Path $PSScriptRoot "operational_capture_etw.ps1"
if (-not (Test-Path -LiteralPath $worker)) { throw "Missing worker: $worker" }
$argList = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-WindowStyle", "Hidden",
    "-File", ("`"" + $worker + "`""),
    "-Hours", ([string]$Hours),
    "-SessionName", $SessionName
)
if ($OutputRoot) { $argList += @("-OutputRoot", ("`"" + $OutputRoot + "`"")) }
if ($HelperPath) { $argList += @("-HelperPath", ("`"" + $HelperPath + "`"")) }
$proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $argList -WindowStyle Hidden -PassThru
Write-Host ("UAC accepted; elevated ETW capture pid=" + $proc.Id + " hours=" + $Hours)
