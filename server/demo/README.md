# Relando live demo service

Status: source ready; the live sandbox is enabled after the private
deployment wiring (Neon, Render, Cloudflare Worker) and the smoke steps.

The Go service for the planned free-tier live demo at
<https://relando.fatter.dev/demo>. It drives a real Engine with a deterministic
simulated fleet. It is not an Agent: it uses the same machine endpoints the real
Agent uses (`/state`, `/observations`, `/due`, job transitions) and the operator
endpoints the Portal uses (`/fleet/confirm`, catalog, releases).

## The scenario

One exclusive session opens a fresh release for a SQL Server baseline:

- entry `sqlserver.baseline` at a new immutable revision per session, gated with
  `startMode: unattended_after_confirm` and an `entryApplied neq` clause so the
  plan converges after a successful apply;
- release `db-baseline-<build>` with `canaryPercent: 10` and `fleetCap: 4`;
- 12 hosts: 10 SQL Server 2022 (one collecting, one late, one precheck failure)
  and 2 SQL Server 2019 (ineligible with the Engine's reason);
- a release predicate on the session build, so old cycles stay isolated without
  deleting Engine rows.

The demo guides the operator through the canary and waves; the plan digest,
batch dry-run, confirmation, jobs and fleet rows are the Engine's. The
simulated Agent applies one step at a time and reports evidence.

## Environment

| Variable | Meaning |
|---|---|
| `ENGINE_URL` | Engine base URL (default `http://127.0.0.1:8080`) |
| `ENGINE_API_KEY` | lab-mode shared key used for machine and operator setup |
| `DEMO_SERVICE_SECRET` | shared secret the Cloudflare Worker sends (empty disables auth for local dev) |
| `DEMO_DEV` | `1` exposes the `/v1/*` dev API for the Vite UI |
| `DEMO_ADDR` / `PORT` | listen address (`PORT` is Render's) |
| `DEMO_ORIGINS` | comma-separated CORS origins for the dev UI |

The production image is `server/demo/Dockerfile` (Render free web service): it
runs MinIO and the Engine as children of the entrypoint, migrates Neon with
`psql`, then runs this service. Postgres is Neon free; artifacts are ephemeral
MinIO and are re-uploaded at every start.

## Local development

Run an Engine (see [the public quickstart](../../docs/public/quickstart.md)) and:

```powershell
$env:ENGINE_URL = "http://127.0.0.1:8080"
$env:ENGINE_API_KEY = "dev-key"
$env:DEMO_DEV = "1"
$env:DEMO_ADDR = ":18092"
go run ./server/demo/cmd/relando-demo-svc
```

Then start a session with `POST /v1/session` and read `/v1/state`; or point the
demo UI at `http://127.0.0.1:18092` (see `site/demo/README.md`).

## Internal API

The Worker calls these with `Authorization: Bearer $DEMO_SERVICE_SECRET`:

- `POST /cycle/start`
- `GET /cycle/{id}/state`
- `GET /cycle/{id}/hosts/{hostId}`
- `POST /cycle/{id}/confirm`
- `POST /cycle/{id}/reset`
- `POST /cycle/{id}/stop`
- `GET /health`

The service validates that every confirmed host belongs to the current cycle
and passes the digests the visitor saw to the Engine; a changed plan becomes a
`plan-changed` skip, never a silent apply.

## Deploy

The free-tier deployment wiring (Neon, Render, Cloudflare Worker) is maintained
privately. The public repository ships the service and the UI; the live sandbox
is enabled after the owner completes the deployment and smoke steps. The Engine
is never exposed: only the Worker reaches the service, and the service holds the
Engine key.
