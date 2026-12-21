#!/bin/sh
# Apply the Engine SQL migrations to DATABASE_URL. Runs inside the Engine image
# as a one-shot compose service (db-migrate). The image ships the migrations
# under /migrations and the PostgreSQL client used here.
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"

# Wait for PostgreSQL before applying anything; the compose healthcheck is the
# primary gate, but a direct invocation must also be safe.
until pg_isready -d "$DATABASE_URL" >/dev/null 2>&1; do
  sleep 1
done

for f in /migrations/*.sql; do
  [ -f "$f" ] || continue
  echo "apply $f"
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"
done

echo "migrations complete"
