# Relando Windows VERSIONINFO generator.
#
# Generates rsrc_windows_<arch>.syso for the three PE commands so `go build`
# links a version resource into the executable:
#
#   agent/cmd/agent                 -> relando-agent.exe
#   agent/cmd/relando-handler-host  -> relando-handler-host.exe
#   agent/cmd/relando-agent-updater -> relando-agent-updater.exe
#
# The resource is generated per build from the single template
# winres/winres.json (ProductName, CompanyName, LegalCopyright, and the
# per-binary FileDescription/InternalName/OriginalFilename), so a stale version
# can never be committed: the .syso files are git-ignored and removed again by
# scripts/build-agent-release.ps1 after the build.
#
# The tool is pinned: `go run github.com/tc-hib/go-winres@<WinresVersion>` is
# used instead of a PATH install so every machine and CI runner generates the
# same bytes without a global tool state. Override -WinresVersion only to bump
# the pin deliberately.
#
# Usage:
#   powershell -File scripts/gen-winres.ps1 -Version 1.0.0
#   powershell -File scripts/gen-winres.ps1 -Version 1.0.0 -Arch arm64
#   powershell -File scripts/gen-winres.ps1 -Clean
param(
    [string]$Version = "",
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$WinresVersion = "v0.3.3",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Template = Join-Path $Root "winres\winres.json"

# The release contract: one row per signed PE. Adding a fourth artifact means
# adding a row here and in scripts/release-manifest.ps1.
$Targets = @(
    [pscustomobject]@{
        Dir              = "agent/cmd/agent"
        InternalName     = "relando-agent"
        OriginalFilename = "relando-agent.exe"
        FileDescription  = "Relando Agent"
    },
    [pscustomobject]@{
        Dir              = "agent/cmd/relando-handler-host"
        InternalName     = "relando-handler-host"
        OriginalFilename = "relando-handler-host.exe"
        FileDescription  = "Relando Handler Host"
    },
    [pscustomobject]@{
        Dir              = "agent/cmd/relando-agent-updater"
        InternalName     = "relando-agent-updater"
        OriginalFilename = "relando-agent-updater.exe"
        FileDescription  = "Relando Agent Updater"
    }
)

function Remove-GeneratedResources {
    foreach ($target in $Targets) {
        $dir = Join-Path $Root $target.Dir
        Get-ChildItem -LiteralPath $dir -Filter "rsrc_windows_*.syso" -File -ErrorAction SilentlyContinue |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
    }
}

if ($Clean) {
    Remove-GeneratedResources
    Write-Host "removed generated .syso files"
    return
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    throw "usage: gen-winres.ps1 -Version <x.y.z> [-Arch amd64] | -Clean"
}
if (-not (Test-Path -LiteralPath $Template)) {
    throw "missing template: $Template"
}

$CleanVersion = $Version.Trim() -replace '^[vV]', ''
if ($CleanVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$') {
    throw "invalid -Version '$Version': expected x.y.z or x.y.z.w with numeric components"
}
$Parts = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], 0)
if ($Matches[4]) { $Parts[3] = [int]$Matches[4] }
foreach ($Part in $Parts) {
    if ($Part -lt 0 -or $Part -gt 65535) {
        throw "invalid -Version '$Version': components must be 0..65535"
    }
}
# VERSIONINFO carries a four-part numeric version; the release tag stays x.y.z.
$Version4 = $Parts -join "."

$GoWinres = "github.com/tc-hib/go-winres@$WinresVersion"
$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("relando-winres-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

Push-Location $Root
try {
    $TemplateText = Get-Content -LiteralPath $Template -Raw
    foreach ($Target in $Targets) {
        $Resolved = $TemplateText.Replace("{{VERSION}}", $Version4)
        $Resolved = $Resolved.Replace("{{FILE_DESCRIPTION}}", $Target.FileDescription)
        $Resolved = $Resolved.Replace("{{INTERNAL_NAME}}", $Target.InternalName)
        $Resolved = $Resolved.Replace("{{ORIGINAL_FILENAME}}", $Target.OriginalFilename)
        if ($Resolved.Contains("{{")) {
            throw "unresolved template token left in $Template"
        }
        $Json = Join-Path $Tmp ($Target.InternalName + ".json")
        [System.IO.File]::WriteAllText($Json, $Resolved, (New-Object System.Text.UTF8Encoding($false)))

        $CmdDir = Join-Path $Root $Target.Dir
        $OutPrefix = Join-Path $CmdDir "rsrc"
        Write-Host "winres $($Target.InternalName) $Version4 ($Arch)"
        & go run $GoWinres make --in $Json --arch $Arch --out $OutPrefix
        if ($LASTEXITCODE -ne 0) {
            throw "go-winres failed for $($Target.InternalName) (exit $LASTEXITCODE)"
        }
        $Syso = "${OutPrefix}_windows_${Arch}.syso"
        if (-not (Test-Path -LiteralPath $Syso)) {
            throw "go-winres did not write $Syso"
        }
        $Size = (Get-Item -LiteralPath $Syso).Length
        if ($Size -le 0) {
            throw "empty resource file: $Syso"
        }
        Write-Host "  wrote $Syso ($Size bytes)"
    }
} finally {
    Pop-Location
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
