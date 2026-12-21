# Quick start

Run the Server (Engine + Portal) and one Agent from source on a single machine.
This is a development/lab setup, not a production topology. "Lab mode" here
means OIDC is not configured and the shared `ENGINE_API_KEY` is used; production
deployments should configure OIDC, TLS, and per-host keys.

## Run the released containers

For the supported v1 deployment, use the public compose stack instead of the
source build below:

```bash
./deploy/compose/quickstart.sh
# Portal: http://localhost:8080
```

It generates `.env` with random secrets, starts PostgreSQL, MinIO, the migration
job, the Engine and the Portal, and waits for health. The release assets include
a digest-pinned `docker-compose.release.yml`. See
[deploy/compose/README.md](../../deploy/compose/README.md) and
[verify.md](verify.md) for image verification.

## Demo source

The public demo source is in [server/demo](../../server/demo/README.md) (Go
service) and [site/demo](../../site/demo/README.md) (React UI + Cloudflare
Worker/Durable Object). The live free-tier sandbox is enabled after the private
deployment wiring and smoke steps; the source and CI build are public.

## Prerequisites

- **Go 1.27.3+** (the `toolchain` directive in `go.mod` upgrades older
  installs automatically).
- **Node.js 22+** and npm for the Portal.
- **PostgreSQL 16**.
- An **S3-compatible object store** (MinIO is the reference).

## 1. Build and test

```bash
go build ./...
go test ./...
```

## 2. Prepare PostgreSQL

Create the database and role (adjust to your installation):

```sql
CREATE ROLE relando LOGIN PASSWORD 'relando';
CREATE DATABASE relando OWNER relando;
```

Apply the migrations in lexical order:

```bash
export DATABASE_URL='postgres://relando:relando@localhost:5432/relando?sslmode=disable'
for f in server/engine/migrations/*.sql; do
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"
done
```

```powershell
$env:DATABASE_URL = "postgres://relando:relando@localhost:5432/relando?sslmode=disable"
Get-ChildItem server/engine/migrations/*.sql | Sort-Object Name | ForEach-Object {
  psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f $_.FullName
}
```

Migrations are idempotent. The Engine seeds the embedded parameter catalog and
the admission backfill at startup.

## 3. Start an object store

Any S3-compatible store works; point the `S3_*` variables at it. For a local
MinIO, CI uses the pinned legacy OSS image (upstream OSS MinIO images are no
longer published anonymously):

```bash
docker run -d --name relando-minio -p 9000:9000 \
  -e MINIO_ROOT_USER=relando \
  -e MINIO_ROOT_PASSWORD=relando-secret \
  bitnamilegacy/minio:2025.7.23-debian-12-r5
```

The Engine creates the `relando-artifacts` bucket on startup if it does not
exist.

## 4. Start the Engine

```bash
export DATABASE_URL='postgres://relando:relando@localhost:5432/relando?sslmode=disable'
export S3_ENDPOINT='http://localhost:9000'
export S3_ACCESS_KEY='relando'
export S3_SECRET_KEY='relando-secret'
export ENGINE_API_KEY='dev-key'
go run ./server/engine/cmd/engine
```

```powershell
$env:DATABASE_URL = "postgres://relando:relando@localhost:5432/relando?sslmode=disable"
$env:S3_ENDPOINT = "http://localhost:9000"
$env:S3_ACCESS_KEY = "relando"
$env:S3_SECRET_KEY = "relando-secret"
$env:ENGINE_API_KEY = "dev-key"
go run ./server/engine/cmd/engine
```

Check it:

```bash
curl http://127.0.0.1:8080/healthz
```

The Engine listens on `:8080`; override with `ENGINE_ADDR`. `ENGINE_API_KEY`
defaults to `dev-key` — set a strong key outside the lab.

## 5. Start the Portal

```bash
cd server/portal
npm ci
npm run dev
```

Open <http://127.0.0.1:5173>. With OIDC unconfigured, sign in with the lab API
key (`dev-key` by default) and choose a role for the session. The Vite dev
server proxies `/api` to `http://127.0.0.1:8080`; set `VITE_ENGINE_PROXY` if the
Engine is elsewhere.

For a production build:

```bash
npm run build
```

## 6. Start an Agent

```bash
export ENGINE_URL='http://127.0.0.1:8080'
export ENGINE_API_KEY='dev-key'
export HOST_ID='host-1'
export AGENT_DB_PATH='./agent.db'
export AGENT_ONCE='false'
go run ./agent/cmd/agent
```

```powershell
$env:ENGINE_URL = "http://127.0.0.1:8080"
$env:ENGINE_API_KEY = "dev-key"
$env:HOST_ID = "host-1"
$env:AGENT_DB_PATH = ".\agent.db"
$env:AGENT_ONCE = "false"
go run ./agent/cmd/agent
```

Useful defaults and switches:

| Variable | Default | Meaning |
|---|---|---|
| `ENGINE_URL` | `http://127.0.0.1:8080` | Engine base URL |
| `ENGINE_API_KEY` | `dev-key` | Shared key or per-host key |
| `HOST_ID` | `lab-host-1` | Host identity |
| `AGENT_DB_PATH` | `agent.db` | SQLite state beside the process |
| `AGENT_ONCE` | `true` | One tick then exit; set `false` to run continuously (30 s ticks) |
| `AGENT_HEALTH` | on | `0` disables the heartbeat/progress (lab kill-switch) |
| `AGENT_AUTO_CONFIRM` | `false` | Lab convenience: confirm the local plan and Engine jobs automatically |
| `AGENT_PACK_TRUST` | unset | Ed25519 trust store for packs, vocabulary, self-update |
| `AGENT_HANDLER_PROFILE` | default deny | Per-pack capability grants |

The Agent reports `ObservedState` on its first tick and the host appears in
Fleet. It keeps its journal, plan cache, lease, observations, and verified
vocabulary revisions in SQLite.

## 7. Deliver something

1. In the Portal, open **Publish → Catalog** and author a `CatalogEntry`
   revision: a `family`, `when`/`requires` predicates, an `executorRef` (the
   core engine is `exec.statement_batch`; extension packs add more), params, and
   an artifact.
2. **Preview fleet impact** to see which hosts the entry would match.
3. Publish the revision and open a **Release** that requires it.
4. If the plan has a gated step (`interactive` or
   `unattended_after_confirm`), confirm it in **Fleet** or **Diagnosis**; the
   whole plan blocks before step 0 until the `planDigest` is confirmed (P14).
   `unattended` plans apply without confirmation.
5. Watch the step in **Fleet → Diagnosis**: plan steps, active install jobs,
   progress, and the terminal reason.

Use the dry-run preview and a harmless test entry to exercise the
plan/confirm/report loop before wiring a real delivery.

## 8. Where to go next

- [Architecture](architecture.md) — protocol properties and the plan lifecycle.
- [Operations](operations.md) — every Portal surface and fleet signal.
- [Vocabulary and admission](vocabulary.md) — parameters, providers, signed
  revisions.
- [Security](security.md) — trust layers and handler isolation.
- [Release and verification](release.md) — release assets, signing modes, and self-update.
- [Verify a release](verify.md) — checksums, attestations, cosign, Ed25519, packs.
