#!/usr/bin/env bash
# Generate a local .env (if missing), start the public compose stack and wait
# for the Portal. This is a development/quickstart helper; production
# deployments should provide their own secrets and TLS termination.
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required" >&2
  exit 1
fi

if [ ! -f .env ]; then
  umask 077
  secret() { openssl rand -hex 24; }
  minio_password="$(secret)"
  postgres_password="$(secret)"
  {
    echo "POSTGRES_USER=relando"
    echo "POSTGRES_PASSWORD=$postgres_password"
    echo "POSTGRES_DB=relando"
    echo "DATABASE_URL=postgres://relando:$postgres_password@postgres:5432/relando?sslmode=disable"
    echo "MINIO_ROOT_USER=relando"
    echo "MINIO_ROOT_PASSWORD=$minio_password"
    echo "S3_ENDPOINT=http://minio:9000"
    echo "S3_ACCESS_KEY=relando"
    echo "S3_SECRET_KEY=$minio_password"
    echo "S3_BUCKET=relando-artifacts"
    echo "S3_USE_SSL=false"
    echo "ENGINE_API_KEY=$(secret)"
    echo "ENGINE_TICKET_SECRET=$(secret)"
    echo "ENGINE_SESSION_COOKIE_SECURE=false"
    echo "ENGINE_PUBLIC_URL="
    echo "ENGINE_OIDC_REDIRECT_URL="
    echo "ENGINE_OIDC_ISSUER="
    echo "ENGINE_OIDC_CLIENT_ID="
    echo "ENGINE_OIDC_CLIENT_SECRET="
    echo "ENGINE_OIDC_DISCOVERY_URL="
    echo "ENGINE_OIDC_AUTH_URL="
    echo "ENGINE_OIDC_TOKEN_URL="
    echo "ENGINE_OIDC_JWKS_URL="
    echo "ENGINE_IMAGE=${ENGINE_IMAGE:-ghcr.io/fatterdev/relando-engine:v1.0.0}"
    echo "PORTAL_IMAGE=${PORTAL_IMAGE:-ghcr.io/fatterdev/relando-portal:v1.0.0}"
    echo "PORTAL_PORT=${PORTAL_PORT:-8080}"
  } > .env
  echo "wrote .env with generated secrets"
fi

docker compose --env-file .env up -d

port="$(grep -E '^PORTAL_PORT=' .env | tail -1 | cut -d= -f2- || true)"
port="${port:-8080}"
for _ in $(seq 1 120); do
  if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
    echo "Portal: http://localhost:${port}"
    exit 0
  fi
  sleep 2
done

echo "Portal did not become healthy; run: docker compose --env-file .env logs" >&2
exit 1
