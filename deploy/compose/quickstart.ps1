# Generate a local .env (if missing), start the public compose stack and wait
# for the Portal. Development/quickstart helper; production deployments should
# provide their own secrets and TLS termination.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'docker is required'
}

function New-Secret {
    $bytes = [byte[]]::new(24)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToHexString($bytes).ToLowerInvariant()
}

if (-not (Test-Path -LiteralPath '.env')) {
    $minioPassword = New-Secret
    $postgresPassword = New-Secret
    $lines = @(
        'POSTGRES_USER=relando'
        "POSTGRES_PASSWORD=$postgresPassword"
        'POSTGRES_DB=relando'
        "DATABASE_URL=postgres://relando:$postgresPassword@postgres:5432/relando?sslmode=disable"
        'MINIO_ROOT_USER=relando'
        "MINIO_ROOT_PASSWORD=$minioPassword"
        'S3_ENDPOINT=http://minio:9000'
        'S3_ACCESS_KEY=relando'
        "S3_SECRET_KEY=$minioPassword"
        'S3_BUCKET=relando-artifacts'
        'S3_USE_SSL=false'
        "ENGINE_API_KEY=$(New-Secret)"
        "ENGINE_TICKET_SECRET=$(New-Secret)"
        'ENGINE_SESSION_COOKIE_SECURE=false'
        'ENGINE_PUBLIC_URL='
        'ENGINE_OIDC_REDIRECT_URL='
        'ENGINE_OIDC_ISSUER='
        'ENGINE_OIDC_CLIENT_ID='
        'ENGINE_OIDC_CLIENT_SECRET='
        'ENGINE_OIDC_DISCOVERY_URL='
        'ENGINE_OIDC_AUTH_URL='
        'ENGINE_OIDC_TOKEN_URL='
        'ENGINE_OIDC_JWKS_URL='
        'ENGINE_IMAGE=ghcr.io/fatterdev/relando-engine:v1.0.0'
        'PORTAL_IMAGE=ghcr.io/fatterdev/relando-portal:v1.0.0'
        'PORTAL_PORT=8080'
    )
    [System.IO.File]::WriteAllText((Join-Path (Get-Location) '.env'), ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host 'wrote .env with generated secrets'
}

& docker compose --env-file .env up -d
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed (exit $LASTEXITCODE)" }

$port = '8080'
$envLine = Get-Content -LiteralPath '.env' | Where-Object { $_ -match '^PORTAL_PORT=' } | Select-Object -Last 1
if ($envLine) { $port = ($envLine -split '=', 2)[1] }
for ($i = 0; $i -lt 120; $i++) {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$port/healthz" -TimeoutSec 3
        if ($response.StatusCode -eq 200) {
            Write-Host "Portal: http://localhost:$port"
            exit 0
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}
throw "Portal did not become healthy; run: docker compose --env-file .env logs"
