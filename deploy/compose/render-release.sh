#!/usr/bin/env bash
# Render the release compose with immutable image digests. Used by the release
# workflow after the multi-arch images are pushed and signed.
set -euo pipefail

version="${1:?usage: render-release.sh <version> <engine-digest> <portal-digest>}"
engine="${2:?usage: render-release.sh <version> <engine-digest> <portal-digest>}"
portal="${3:?usage: render-release.sh <version> <engine-digest> <portal-digest>}"

case "$engine" in sha256:*) ;; *) echo "engine digest must start with sha256:" >&2; exit 1 ;; esac
case "$portal" in sha256:*) ;; *) echo "portal digest must start with sha256:" >&2; exit 1 ;; esac

cd "$(dirname "$0")"

sed \
  -e "s#\${ENGINE_IMAGE:-[^}]*}#ghcr.io/fatterdev/relando-engine@${engine}#g" \
  -e "s#\${PORTAL_IMAGE:-[^}]*}#ghcr.io/fatterdev/relando-portal@${portal}#g" \
  docker-compose.yml > docker-compose.release.yml

cat > container-digests.json <<EOF
{
  "version": "${version}",
  "engine": "${engine}",
  "portal": "${portal}"
}
EOF

echo "wrote docker-compose.release.yml and container-digests.json"
