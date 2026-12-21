#!/bin/sh
# Render free-tier demo entrypoint: migrate Neon, start MinIO and the Engine,
# then run the demo service in the foreground on Render's PORT.
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"
: "${ENGINE_API_KEY:?ENGINE_API_KEY is required}"
: "${ENGINE_TICKET_SECRET:?ENGINE_TICKET_SECRET is required}"
: "${MINIO_ROOT_PASSWORD:?MINIO_ROOT_PASSWORD is required}"

export ENGINE_ADDR="${ENGINE_ADDR:-127.0.0.1:8080}"
export ENGINE_URL="${ENGINE_URL:-http://127.0.0.1:8080}"
export ENGINE_OIDC_ISSUER=""
export ENGINE_SESSION_COOKIE_SECURE="false"
export ENGINE_METRICS_PUBLIC="${ENGINE_METRICS_PUBLIC:-0}"
export ENGINE_TICKET_SECRET="${ENGINE_TICKET_SECRET:?ENGINE_TICKET_SECRET is required}"
export S3_ENDPOINT="${S3_ENDPOINT:-http://127.0.0.1:9000}"
export S3_BUCKET="${S3_BUCKET:-relando-artifacts}"
export MINIO_ROOT_USER="${MINIO_ROOT_USER:-relando}"
export MINIO_ROOT_PASSWORD="${MINIO_ROOT_PASSWORD:?MINIO_ROOT_PASSWORD is required}"
export S3_ACCESS_KEY="${S3_ACCESS_KEY:-$MINIO_ROOT_USER}"
export S3_SECRET_KEY="${S3_SECRET_KEY:-$MINIO_ROOT_PASSWORD}"

MIGRATE_URL="${DATABASE_URL_DIRECT:-$DATABASE_URL}"
for migration in /migrations/*.sql; do
  echo "demo: applying $migration"
  psql "$MIGRATE_URL" -v ON_ERROR_STOP=1 -f "$migration"
done

mkdir -p /data/minio
minio server /data/minio --address 127.0.0.1:9000 --console-address 127.0.0.1:9001 &
/usr/local/bin/engine &
exec /usr/local/bin/relando-demo-svc
