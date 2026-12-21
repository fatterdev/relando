[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$ZipPath = "",
    [string]$Url = "",
    [string]$OutputRoot = ""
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
$sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ZipPath).Hash.ToUpperInvariant()

$templateDir = Join-Path $PSScriptRoot 'templates'
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path $PSScriptRoot 'manifests'
}
$outDir = Join-Path $OutputRoot "r/Relando/RelandoAgent/$Version"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$replacements = @{
    '__VERSION__' = $Version
    '__URL__'     = $Url
    '__SHA256__'  = $sha256
}
foreach ($name in @('Relando.RelandoAgent.yaml', 'Relando.RelandoAgent.installer.yaml', 'Relando.RelandoAgent.locale.en-US.yaml')) {
    $text = Get-Content -LiteralPath (Join-Path $templateDir $name) -Raw
    foreach ($key in $replacements.Keys) {
        $text = $text.Replace($key, $replacements[$key])
    }
    [System.IO.File]::WriteAllText((Join-Path $outDir $name), $text, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Host "winget manifests: $outDir"
Write-Host "sha256: $sha256"
