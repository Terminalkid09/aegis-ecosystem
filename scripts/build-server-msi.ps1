<#
.SYNOPSIS
  Build one of the Aegis Windows server MSIs.

.DESCRIPTION
  The Windows package matrix mirrors the Debian packages:

    aegis-server  - Aegis only (Brain, Link, dashboard, PostgreSQL, Redis, Caddy)
    kraken-server - Kraken only (app, sensors, broker, RDP, private DB/Redis)
    aegis-suite   - both stacks, with the same source as the Linux suite

  Each MSI is self-contained, installs `aegisctl` in the machine PATH, and asks for
  the public FQDN/ACME email/port only when Aegis is included. The packages use
  Docker Desktop at runtime; they do not install a pre-login Windows service.

  Run this script once per edition:
    .\scripts\build-server-msi.ps1 -Edition aegis -Version 5.0.0 -SelfSigned
    .\scripts\build-server-msi.ps1 -Edition kraken -Version 5.0.0 -SelfSigned
    .\scripts\build-server-msi.ps1 -Edition suite -Version 5.0.0 -SelfSigned

  Offline variant: pass -OfflineImages ARCHIVE containing the verified OCI
  archive produced by deploy/airgap/offline-images.sh (with .sha256 and
  .images.txt sidecars). The MSI embeds it under offline\ and aegisctl loads it
  before starting Compose with --no-build --pull never. The output file gets
  the -offline suffix so standard and offline packages never overwrite.
#>
param(
    [string]$Version = "5.0.0",
    [string]$OutDir = "dist",
    [ValidateSet("aegis", "kraken", "suite")]
    [string]$Edition = "suite",
    [string]$PayloadDir = "",
    [string]$OfflineImages = "",
    [switch]$TestSign,
    [switch]$SelfSigned,
    [switch]$ProductionSign,
    [string]$SelfSignedSubject = "CN=Aegis Pilot Signing",
    [int]$SelfSignedDays = 1095,
    [string]$PfxPath = "",
    [string]$PfxPasswordEnv = "AEGIS_MSI_PFX_PASSWORD",
    [switch]$AllowEmptyPfxPassword,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$SignToolPath = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root $OutDir
New-Item -ItemType Directory -Path $out -Force | Out-Null

switch ($Edition) {
    "aegis" {
        $productName = "Aegis Server"
        $installFolder = "Aegis Server"
        $featureTitle = "Aegis Server"
        $upgradeCode = "{A1E7F2A0-3E8B-4E8B-9F3D-5A7F1C2D4E61}"
        $registryName = "Server"
        $settingsGuid = "{D1A2B3C4-5D6E-4F70-8123-4567890ABCD1}"
        $aegisctlPathGuid = "{D2A2B3C4-5D6E-4F70-8123-4567890ABCD2}"
        $hasAegis = "1"
        $stem = "aegis-server"
        $editionDir = "aegis"
    }
    "kraken" {
        $productName = "Kraken Server"
        $installFolder = "Kraken Server"
        $featureTitle = "Kraken Server"
        $upgradeCode = "{B2E7F2A0-3E8B-4E8B-9F3D-5A7F1C2D4E62}"
        $registryName = "Kraken"
        $settingsGuid = "{E1A2B3C4-5D6E-4F70-8123-4567890ABCD3}"
        $aegisctlPathGuid = "{E2A2B3C4-5D6E-4F70-8123-4567890ABCD4}"
        $hasAegis = "0"
        $stem = "kraken-server"
        $editionDir = "kraken"
    }
    "suite" {
        $productName = "Aegis Suite"
        $installFolder = "Aegis Suite"
        $featureTitle = "Aegis Suite"
        $upgradeCode = "{C7E7F2A0-3E8B-4E8B-9F3D-5A7F1C2D4E60}"
        $registryName = "Suite"
        $settingsGuid = "{F1A2B3C4-5D6E-4F70-8123-4567890ABCD5}"
        $aegisctlPathGuid = "{F2A2B3C4-5D6E-4F70-8123-4567890ABCD6}"
        $hasAegis = "1"
        $stem = "aegis-suite"
        $editionDir = "aegis-suite"
    }
}

$signingStem = $stem
if ($OfflineImages) {
    if (-not (Test-Path -LiteralPath $OfflineImages)) {
        throw "offline image archive not found: $OfflineImages"
    }
    $OfflineImages = (Resolve-Path -LiteralPath $OfflineImages).Path
    foreach ($sidecar in @("$OfflineImages.sha256", "$OfflineImages.images.txt")) {
        if (-not (Test-Path -LiteralPath $sidecar)) {
            throw "offline archive sidecar missing: $sidecar"
        }
    }
    $expected = ((Get-Content -LiteralPath "$OfflineImages.sha256" -TotalCount 1) -split '\s+')[0].ToLowerInvariant()
    if (-not $expected) { throw "offline archive checksum sidecar is empty: $OfflineImages.sha256" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $OfflineImages).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "offline archive SHA-256 mismatch for $OfflineImages (expected $expected, got $actual)"
    }
    $signingStem = "$stem-offline"
    Write-Host "Offline OCI archive verified: $OfflineImages ($actual)"
}

$stage = Join-Path $root ".tmp\server-msi-$Edition-$Version"
if (-not $PayloadDir) {
    $PayloadDir = Join-Path $stage "payload"
    if (Test-Path -LiteralPath $PayloadDir) {
        Remove-Item -LiteralPath $PayloadDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $PayloadDir -Force | Out-Null
} else {
    $PayloadDir = (Resolve-Path -LiteralPath $PayloadDir).Path
}

function Copy-Tree {
    param(
        [string]$Source,
        [string]$Destination,
        [string[]]$ExcludeDirs = @(),
        [string[]]$ExcludeFiles = @()
    )
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "source tree not found: $Source"
    }
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
        if ($item.PSIsContainer -and $ExcludeDirs -contains $item.Name) { continue }
        if (-not $item.PSIsContainer -and $ExcludeFiles -contains $item.Name) { continue }
        $target = Join-Path $Destination $item.Name
        if ($item.PSIsContainer) {
            Copy-Tree -Source $item.FullName -Destination $target `
                -ExcludeDirs $ExcludeDirs -ExcludeFiles $ExcludeFiles
        } else {
            Copy-Item -LiteralPath $item.FullName -Destination $target -Force
        }
    }
}

function Copy-File {
    param([string]$Source, [string]$Destination)
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "file not found: $Source"
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $Destination) -Force | Out-Null
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, $Text, $utf8)
}

function Copy-CommonPayload {
    param([string]$Destination)
    $bin = Join-Path $Destination "bin"
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    Copy-File (Join-Path $root "packaging\windows\server\aegisctl.cmd") (Join-Path $bin "aegisctl.cmd")
    Copy-File (Join-Path $root "packaging\windows\server\configure-server.ps1") `
        (Join-Path $bin "configure-server.ps1")

    $aegisctlText = Get-Content -LiteralPath (Join-Path $root "packaging\windows\server\aegisctl.ps1") -Raw
    $aegisctlText = $aegisctlText.Replace("__VERSION__", $Version)
    $aegisctlText = $aegisctlText.Replace("__EDITION__", $Edition)
    $aegisctlText = $aegisctlText.Replace("__REGISTRY_NAME__", $registryName)
    Write-Utf8NoBom (Join-Path $bin "aegisctl.ps1") $aegisctlText

    $docs = Join-Path $Destination "docs"
    Copy-File (Join-Path $root (Join-Path "packaging\server" (Join-Path $editionDir "README.md"))) (Join-Path $docs "SERVER.md")
    Copy-File (Join-Path $root "docs\AEGISCTL_CLI.md") (Join-Path $docs "AEGISCTL_CLI.md")
    Copy-File (Join-Path $root "docs\PACKAGING.md") (Join-Path $docs "PACKAGING.md")
    Copy-File (Join-Path $root "docs\MONITORING.md") (Join-Path $docs "MONITORING.md")
    Copy-File (Join-Path $root "docs\AIRGAPPED_TACTICAL.md") (Join-Path $docs "AIRGAPPED_TACTICAL.md")
    Copy-File (Join-Path $root "docs\RELEASE_POLICY.md") (Join-Path $docs "RELEASE_POLICY.md")
    Copy-File (Join-Path $root "LICENSE") (Join-Path $docs "LICENSE")
    Copy-File (Join-Path $root "NOTICE") (Join-Path $docs "NOTICE")
    Copy-File (Join-Path $root "THIRD_PARTY_NOTICES.md") (Join-Path $docs "THIRD_PARTY_NOTICES.md")
}

function Build-AegisPayload {
    param([string]$Destination, [switch]$IncludeKraken)
    $aegis = Join-Path $Destination "aegis"
    New-Item -ItemType Directory -Path $aegis -Force | Out-Null

    foreach ($file in @(
        "docker-compose.yml", "docker-compose.prod.yml", "docker-compose.mtls.yml",
        "docker-compose.ha.yml", "Caddyfile", "Caddyfile.mtls", ".env.example"
    )) {
        Copy-File (Join-Path $root $file) (Join-Path $aegis $file)
    }

    Copy-Tree (Join-Path $root "aegis-brain") (Join-Path $aegis "aegis-brain") `
        -ExcludeDirs @(".venv", "__pycache__", ".pytest_cache", ".pytest-temp", "tests",
                       ".ruff_cache", ".mypy_cache", "htmlcov", ".git", ".github") `
        -ExcludeFiles @(".coverage")

    Copy-Tree (Join-Path $root "frontend") (Join-Path $aegis "frontend") `
        -ExcludeDirs @("node_modules", "dist", "test-results", "e2e", ".vite", ".cache",
                       "coverage", ".git", ".github") `
        -ExcludeFiles @("playwright.config.ts", ".env", ".env.local")

    if ($IncludeKraken) {
        Copy-Tree (Join-Path $root "services\kraken") (Join-Path $aegis "services\kraken") `
            -ExcludeDirs @("tests", "secrets", "data", "monitoring", "nginx", "__pycache__",
                           ".pytest_cache", ".ruff_cache", "htmlcov", ".git", ".github") `
            -ExcludeFiles @(".env", ".coverage")
        Copy-Tree (Join-Path $root "packaging\server\monitoring") (Join-Path $Destination "monitoring") `
            -ExcludeFiles @("aegis-monitoring.service", "monitoring-env.sh", "monitoring-up.sh", "monitoring-down.sh")
    }

    New-Item -ItemType Directory -Path (Join-Path $aegis "scripts") -Force | Out-Null
    Copy-File (Join-Path $root "scripts\backup-db.sh") (Join-Path $aegis "scripts\backup-db.sh")
    Copy-File (Join-Path $root "scripts\backup-pki.sh") (Join-Path $aegis "scripts\backup-pki.sh")
    Write-Utf8NoBom (Join-Path $aegis "secrets\README.txt") `
        "This directory is mounted read-only at /run/secrets.`nDo not add secrets here unless the deployment intentionally uses file-mounted secrets.`n"
}

function Build-KrakenPayload {
    param([string]$Destination)
    $kraken = Join-Path $Destination "kraken"
    New-Item -ItemType Directory -Path $kraken -Force | Out-Null
    Copy-File (Join-Path $root "packaging\server\kraken\docker-compose.yml") `
        (Join-Path $kraken "docker-compose.yml")
    Copy-File (Join-Path $root "packaging\server\kraken\docker-compose.native-vm.yml") `
        (Join-Path $kraken "docker-compose.native-vm.yml")
    Copy-File (Join-Path $root "frontend\src\lib\design-tokens.json") `
        (Join-Path $kraken "design-tokens.json")
    Copy-Tree (Join-Path $root "services\kraken") (Join-Path $kraken "services\kraken") `
        -ExcludeDirs @("tests", "secrets", "data", "monitoring", "nginx", "__pycache__",
                       ".pytest_cache", ".ruff_cache", "htmlcov", ".git", ".github") `
        -ExcludeFiles @(".env", ".coverage")
    Write-Utf8NoBom (Join-Path $kraken "secrets\README.txt") `
        "Kraken stores generated secrets in C:\ProgramData\Aegis\secrets.`n"
}

if (-not $PayloadDir) { throw "PayloadDir must not be empty" }

if (-not (Test-Path -LiteralPath (Join-Path $PayloadDir "bin\aegisctl.ps1"))) {
    switch ($Edition) {
        "aegis" {
            Build-AegisPayload -Destination $PayloadDir
        }
        "kraken" {
            Build-KrakenPayload -Destination $PayloadDir
        }
        "suite" {
            Build-AegisPayload -Destination $PayloadDir -IncludeKraken
        }
    }
    Copy-CommonPayload -Destination $PayloadDir
    $bin = Join-Path $PayloadDir "bin"
} else {
    $bin = Join-Path $PayloadDir "bin"
}

# Replace the edition placeholders in a caller-supplied payload too.
$aegisctlPath = Join-Path $bin "aegisctl.ps1"
if (Test-Path -LiteralPath $aegisctlPath) {
    $text = Get-Content -LiteralPath $aegisctlPath -Raw
    $text = $text.Replace("__VERSION__", $Version)
    $text = $text.Replace("__EDITION__", $Edition)
    $text = $text.Replace("__REGISTRY_NAME__", $registryName)
    Write-Utf8NoBom $aegisctlPath $text
}

if ($OfflineImages) {
    $offlineDest = Join-Path $PayloadDir "offline"
    New-Item -ItemType Directory -Path $offlineDest -Force | Out-Null
    Copy-File $OfflineImages (Join-Path $offlineDest "images.tar.gz")
    Copy-File "$OfflineImages.sha256" (Join-Path $offlineDest "images.tar.gz.sha256")
    Copy-File "$OfflineImages.images.txt" (Join-Path $offlineDest "images.tar.gz.images.txt")
}

function Get-StableGuid([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)) } finally { $sha.Dispose() }
    return ([guid]::new([byte[]]$bytes[0..15])).ToString().ToUpper()
}

function Get-StableId([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)) } finally { $sha.Dispose() }
    return (($bytes[0..7] | ForEach-Object { $_.ToString("x2") }) -join "")
}

$xmlEscape = { param($v) [Security.SecurityElement]::Escape([string]$v) }
$componentIds = New-Object System.Collections.Generic.List[string]
$xml = New-Object System.Text.StringBuilder
[void]$xml.AppendLine('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">')
[void]$xml.AppendLine('  <Fragment>')
[void]$xml.AppendLine('    <DirectoryRef Id="INSTALLFOLDER">')

function Emit-Directory {
    param(
        [string]$Path,
        [string]$RelativePath,
        [int]$Depth
    )
    $indent = "  " * ($Depth + 3)
    $subIndent = "  " * ($Depth + 4)
    $name = Split-Path -Leaf $Path
    $dirId = "dir_" + (Get-StableId "dir:$RelativePath")
    if ($RelativePath -ne "") {
        [void]$xml.AppendLine("$indent<Directory Id=`"$dirId`" Name=`"$(& $xmlEscape $name)`">")
    }

    $files = @(Get-ChildItem -LiteralPath $Path -File -Force | Sort-Object Name)
    if ($files.Count -gt 0) {
        $componentKey = "component:$RelativePath"
        $componentId = "cmp_" + (Get-StableId $componentKey)
        $componentIds.Add($componentId)
        [void]$xml.AppendLine("$subIndent<Component Id=`"$componentId`" Guid=`"$(Get-StableGuid $componentKey)`">")
        $first = $true
        foreach ($file in $files) {
            $fileKey = "file:$RelativePath/$($file.Name)"
            $fileId = "fil_" + (Get-StableId $fileKey)
            $source = [Security.SecurityElement]::Escape($file.FullName)
            $keyPath = if ($first) { ' KeyPath="yes"' } else { "" }
            [void]$xml.AppendLine("$subIndent  <File Id=`"$fileId`" Source=`"$source`"$keyPath />")
            $first = $false
        }
        [void]$xml.AppendLine("$subIndent</Component>")
    }

    $dirs = @(Get-ChildItem -LiteralPath $Path -Directory -Force | Sort-Object Name)
    foreach ($dir in $dirs) {
        $childRelative = if ($RelativePath) { "$RelativePath/$($dir.Name)" } else { $dir.Name }
        Emit-Directory -Path $dir.FullName -RelativePath $childRelative -Depth ($Depth + 1)
    }

    if ($RelativePath -ne "") {
        [void]$xml.AppendLine("$indent</Directory>")
    }
}

Emit-Directory -Path $PayloadDir -RelativePath "" -Depth 0

[void]$xml.AppendLine('    </DirectoryRef>')
[void]$xml.AppendLine('    <ComponentGroup Id="Payload">')
foreach ($id in $componentIds) {
    [void]$xml.AppendLine("      <ComponentRef Id=`"$id`" />")
}
[void]$xml.AppendLine('    </ComponentGroup>')
[void]$xml.AppendLine('  </Fragment>')
[void]$xml.AppendLine('</Wix>')

New-Item -ItemType Directory -Path $stage -Force | Out-Null
$fragment = Join-Path $stage "payload.wxs"
Write-Utf8NoBom $fragment $xml.ToString()

$wix = Join-Path $root ".tmp\wix5\wix.exe"
if (-not (Test-Path -LiteralPath $wix)) {
    $command = Get-Command wix.exe -ErrorAction SilentlyContinue
    if (-not $command) {
        throw "WiX 5 not found. Run: dotnet tool install --tool-path .tmp/wix5 wix --version 5.0.2"
    }
    $wix = $command.Source
}

$wxs = Join-Path $root "packaging\windows\server\aegis-server.wxs"
$license = Join-Path $root "packaging\windows\server\license.rtf"
$msi = Join-Path $out "$stem-$Version-x64.msi"
if ($OfflineImages) {
    $msi = Join-Path $out "$stem-$Version-offline-x64.msi"
}

$wixArgs = @(
    "build", $wxs, $fragment,
    "-arch", "x64",
    "-ext", "WixToolset.UI.wixext",
    "-d", "Version=$Version",
    "-d", "ProductName=$productName",
    "-d", "InstallFolder=$installFolder",
    "-d", "FeatureTitle=$featureTitle",
    "-d", "UpgradeCode=$upgradeCode",
    "-d", "RegistryName=$registryName",
    "-d", "Edition=$Edition",
    "-d", "HasAegis=$hasAegis",
    "-d", "SettingsGuid=$settingsGuid",
    "-d", "AegisctlPathGuid=$aegisctlPathGuid",
    "-d", "LicenseRtf=$license",
    "-o", $msi
)
& $wix @wixArgs
if ($LASTEXITCODE -ne 0) { throw "WiX build failed (exit $LASTEXITCODE)" }
if (-not (Test-Path -LiteralPath $msi)) { throw "MSI not produced: $msi" }

function Resolve-SignTool([string]$ExplicitPath) {
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "signtool.exe not found: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        $candidate = Get-ChildItem -LiteralPath $kitsRoot -Recurse -Filter signtool.exe `
            -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    throw "signtool.exe not found. Install the Windows SDK or pass -SignToolPath."
}

if (($TestSign -and $ProductionSign) -or ($TestSign -and $SelfSigned) -or ($ProductionSign -and $SelfSigned)) {
    throw "Use only one of -TestSign, -SelfSigned or -ProductionSign."
}

$productionSigning = $ProductionSign -or (-not $TestSign -and -not $SelfSigned -and $PfxPath)
if ($productionSigning) {
    if (-not $PfxPath) {
        throw "Production signing requires -PfxPath (or -ProductionSign with a PFX)."
    }
    if (-not (Test-Path -LiteralPath $PfxPath)) { throw "PFX not found: $PfxPath" }
    $PfxPath = (Resolve-Path -LiteralPath $PfxPath).Path
    if (-not $TimestampUrl -or $TimestampUrl -notmatch '^https?://') {
        throw "A production signature needs an RFC 3161 timestamp URL."
    }
    $signTool = Resolve-SignTool $SignToolPath
    $signArgs = @("sign", "/fd", "SHA256", "/td", "SHA256", "/tr", $TimestampUrl, "/f", $PfxPath)
    $pfxPassword = [Environment]::GetEnvironmentVariable($PfxPasswordEnv)
    if (-not $pfxPassword -and -not $AllowEmptyPfxPassword) {
        throw "Set $PfxPasswordEnv for the PFX, or pass -AllowEmptyPfxPassword for an unencrypted PFX."
    }
    if ($pfxPassword) { $signArgs += @("/p", $pfxPassword) }
    $signArgs += $msi
    & $signTool @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed (exit $LASTEXITCODE)" }
    & $signTool verify /pa /v $msi | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed (exit $LASTEXITCODE)" }
    $signature = Get-AuthenticodeSignature -FilePath $msi
    if ($signature.Status -ne "Valid") {
        throw "MSI signature is not trusted (status: $($signature.Status)). Install the signing root on this host or use a public certificate."
    }
    if (-not $signature.TimeStamperCertificate) {
        throw "MSI signature has no RFC 3161 timestamp."
    }
    Write-Host "Authenticode production signature: Valid, signer=$($signature.SignerCertificate.Subject)"
} elseif ($SelfSigned) {
    # Free pilot profile: no paid Authenticode certificate. The certificate is
    # self-signed and remains valid for the pilot; trust is distributed inside
    # the organisation (GPO/Intune: Root + Trusted Publishers).
    if ($SelfSignedDays -lt 30) { throw "SelfSignedDays must be at least 30." }
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $SelfSignedSubject `
        -FriendlyName "Aegis Server Pilot Signing" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddDays($SelfSignedDays)
    Export-Certificate -Cert $cert -FilePath (Join-Path $out "$signingStem-pilot-signing.cer") | Out-Null
    $pilotSign = @{
        FilePath = $msi
        Certificate = $cert
        HashAlgorithm = "SHA256"
        ErrorAction = "Stop"
    }
    if ($TimestampUrl -and $TimestampUrl -match '^https?://') {
        $pilotSign.TimestampServer = $TimestampUrl
    }
    Set-AuthenticodeSignature @pilotSign | Out-Null
    $signature = Get-AuthenticodeSignature -FilePath $msi
    if ($signature.Status -eq "NotSigned") { throw "MSI is still unsigned after Set-AuthenticodeSignature" }
    $thumb = $cert.Thumbprint
    Write-Host "Authenticode pilot self-signed status: $($signature.Status) thumbprint=$thumb"
    Write-Host "Trust this certificate internally (Root + Trusted Publishers): $signingStem-pilot-signing.cer"
} elseif ($TestSign) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=Aegis Test Signing" `
        -FriendlyName "Aegis Server Test Signing (ephemeral)" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddDays(2)
    Export-Certificate -Cert $cert -FilePath (Join-Path $out "$signingStem-test-signing.cer") | Out-Null
    Set-AuthenticodeSignature -FilePath $msi -Certificate $cert `
        -HashAlgorithm SHA256 -ErrorAction Stop | Out-Null
    $signature = Get-AuthenticodeSignature -FilePath $msi
    if ($signature.Status -eq "NotSigned") { throw "MSI is still unsigned after Set-AuthenticodeSignature" }
    Write-Host "Authenticode test signature status: $($signature.Status)"
}

$hash = Get-FileHash -Algorithm SHA256 -LiteralPath $msi
"$($hash.Hash.ToLower())  $(Split-Path -Leaf $msi)" |
    Set-Content -LiteralPath "${msi}.sha256" -Encoding ascii
$sig = Get-AuthenticodeSignature -FilePath $msi
$mode = if ($productionSigning) { "production" } elseif ($SelfSigned) { "self-signed" } elseif ($TestSign) { "test" } else { "unsigned" }
$info = [ordered]@{
    schema = "aegis-package-signing-v1"
    package = Split-Path -Leaf $msi
    edition = $Edition
    mode = $mode
    status = [string]$sig.Status
    signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    timestamp = if ($sig.TimeStamperCertificate) { $sig.TimeStamperCertificate.Subject } else { $null }
    trust_scope = if ($SelfSigned) { "internal-pilot-root-and-trusted-publishers" } else { $null }
    offline = [bool]$OfflineImages
    sha256 = $hash.Hash.ToLower()
}
$info | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "${msi}.signing.json" -Encoding ascii
Write-Host "MSI: $msi"
Write-Host "Edition: $Edition"
Write-Host "SHA256: $($hash.Hash.ToLower())"
