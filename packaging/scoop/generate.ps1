[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$ZipPath = "",
    [string]$Url = "",
    [string]$OutputPath = ""
)

$ErrorActionPreference = 'Stop'
$Version = $Version.Trim() -replace '^[vV]', ''
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "invalid -Version '$Version': expected x.y.z"
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([string]::IsNullOrWhiteSpace($ZipPath)) {
    $ZipPath = Join-Path $root "dist/release/relando-agent-windows-amd64-$Version.zip"
}
if (-not (Test-Path -LiteralPath $ZipPath)) {
    throw "ZIP not found: $ZipPath (build the release or pass -ZipPath)"
}
if ([string]::IsNullOrWhiteSpace($Url)) {
    $Url = "https://github.com/fatterdev/relando/releases/download/v$Version/relando-agent-windows-amd64-$Version.zip"
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $PSScriptRoot 'relando-agent.json'
}
$sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ZipPath).Hash.ToLowerInvariant()
$text = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'relando-agent.json.template') -Raw
$text = $text.Replace('__VERSION__', $Version).Replace('__URL__', $Url).Replace('__SHA256__', $sha256)
[System.IO.File]::WriteAllText($OutputPath, $text, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "scoop manifest: $OutputPath"
Write-Host "sha256: $sha256"
