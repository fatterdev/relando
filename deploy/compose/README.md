# Public compose deployment

This is the supported v1 container deployment for the Relando Engine and Portal.
It is a public, secret-free stack definition: no lab API key, no seeded fleet,
no default database password.

## Quick start

```bash
./quickstart.sh
# Portal: http://localhost:8080
```

`quickstart.sh` generates `.env` with random secrets on first run, starts
PostgreSQL, MinIO, the migration job, the Engine and the Portal, and waits for
`/healthz`. On Windows use `pwsh ./quickstart.ps1`.

The default images are pinned by the release version tag. The release assets
include `docker-compose.release.yml`, which pins both images by immutable
`@sha256:` digest; use that file for a reproducible deployment.

## Production notes

- Terminate TLS in front of the Portal, set `ENGINE_PUBLIC_URL=https://...`
  (and/or `ENGINE_OIDC_REDIRECT_URL`) and
  `ENGINE_SESSION_COOKIE_SECURE=true`.
- Replace the local PostgreSQL/MinIO services with managed services by setting
  `DATABASE_URL` and `S3_*` in `.env`; the Engine uses the same configuration.
- Keep the S3 bucket private. The Engine serves artifacts through authenticated
  endpoints by default.
- `ENGINE_API_KEY` is required for machine/API access. OIDC is optional;
  configure it as well if the Portal should use an identity provider.
- The Engine image also carries the SQL migrations and the `db-migrate` entry
  point; the compose `db-migrate` service applies them once before the Engine
  starts.

## Verify the images

```bash
IDENTITY='^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$'
ISSUER=https://token.actions.githubusercontent.com
cosign verify --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/fatterdev/relando-engine@sha256:...
cosign verify --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/fatterdev/relando-portal@sha256:...
cosign verify-attestation --type spdxjson --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" ghcr.io/fatterdev/relando-engine@sha256:...
```

The certificate identity is the public release workflow
(`https://github.com/fatterdev/relando/.github/workflows/release.yml@refs/tags/v*`)
and the issuer is `https://token.actions.githubusercontent.com`. See
`docs/public/verify.md`.
