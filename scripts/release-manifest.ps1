# Relando release manifest.
#
# Writes relando-agent-release.json for the three Windows PE files of an Agent
# release: SHA-256, size, Authenticode status, and the VERSIONINFO fields
# (FileVersion/ProductVersion/ProductName/FileDescription/OriginalFilename).
#
# The manifest must describe the exact bytes that are published, so it is
# written after the signing step (or over the unsigned release bytes when the
# v1 `signing: none` policy is selected):
#   - scripts/build-agent-release.ps1 calls it after the local/manual
#     Authenticode step;
#   - the release workflow calls it again after SignPath returns the signed
#     artifacts (with -RequireSigned), or over dist/release for unsigned v1
#     releases (the manifest records authenticode: NotSigned).
#
# Usage:
#   powershell -File scripts/release-manifest.ps1 -Dir dist/agent -Version 1.0.0
#   powershell -File scripts/release-manifest.ps1 -Dir signed -Version 1.0.0 -RequireSigned
param(
    [Parameter(Mandatory = $true)]
    [string]$Dir,
    [string]$Version = "",
    [string]$OutFile = "",
    [switch]$RequireSigned
)

$ErrorActionPreference = "Stop"

$OnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
$ResolvedDir = (Resolve-Path -LiteralPath $Dir).Path
$Names = @("relando-agent.exe", "relando-handler-host.exe", "relando-agent-updater.exe")

$files = @()
foreach ($Name in $Names) {
    $Path = Join-Path $ResolvedDir $Name
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "missing release file: $Path"
    }
    $Item = Get-Item -LiteralPath $Path
    $Info = $Item.VersionInfo
    $Status = "NotSupported"
    if ($OnWindows) {
        $Status = [string](Get-AuthenticodeSignature -FilePath $Path).Status
    }
    $files += [pscustomobject]@{
        name             = $Name
        sha256           = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
        size             = $Item.Length
        authenticode     = $Status
        fileVersion      = [string]$Info.FileVersion
        productVersion   = [string]$Info.ProductVersion
        productName      = [string]$Info.ProductName
        fileDescription  = [string]$Info.FileDescription
        originalFilename = [string]$Info.OriginalFilename
    }
}

if ($RequireSigned) {
    foreach ($File in $files) {
        if ($File.authenticode -ne "Valid") {
            throw "Authenticode status for $($File.name) is '$($File.authenticode)'; -RequireSigned requires Valid"
        }
    }
}

# One build must expose one ProductVersion (P1.1). An empty value means the
# host cannot read PE metadata (non-Windows), which is not a mismatch.
$Distinct = @($files | ForEach-Object { $_.productVersion } | Sort-Object -Unique)
if ($Distinct.Count -gt 1) {
    throw "ProductVersion mismatch across the release files: $($Distinct -join ', ')"
}

$ReleaseVersion = $Version.Trim() -replace '^[vV]', ''
if ([string]::IsNullOrWhiteSpace($ReleaseVersion)) {
    $ProductVersion = [string]$files[0].productVersion
    if ($ProductVersion -match '^\d+\.\d+\.\d+\.0$') {
        $ReleaseVersion = $ProductVersion.Substring(0, $ProductVersion.Length - 2)
    } else {
        $ReleaseVersion = $ProductVersion
    }
}
if ([string]::IsNullOrWhiteSpace($ReleaseVersion)) {
    throw "cannot determine the release version from the PE metadata; pass -Version <x.y.z>"
}

$manifest = [pscustomobject]@{
    product     = "Relando"
    version     = $ReleaseVersion
    signed      = (@($files | Where-Object { $_.authenticode -eq "Valid" }).Count -eq $files.Count)
    generatedAt = (Get-Date).ToUniversalTime().ToString("o")
    files       = $files
}

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $OutFile = Join-Path $ResolvedDir "relando-agent-release.json"
}
$Json = $manifest | ConvertTo-Json -Depth 5
# No BOM: the manifest is consumed by scripts and by Go JSON decoders.
[System.IO.File]::WriteAllText($OutFile, $Json, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "manifest: $OutFile"
foreach ($File in $files) {
    Write-Host ("  {0}  authenticode={1}  fileVersion={2}  productVersion={3}" -f `
        $File.name, $File.authenticode, $File.fileVersion, $File.productVersion)
    Write-Host ("    sha256={0}  size={1}" -f $File.sha256, $File.size)
}
