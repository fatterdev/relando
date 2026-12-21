# Relando live demo UI

Status: source ready; the live sandbox is enabled after the private deployment
wiring (Neon, Render, Cloudflare Worker) and the smoke steps.

React + TypeScript + Vite UI for the planned live demo
(`relando.fatter.dev/demo`), plus the Cloudflare Worker and Durable Object that
own the exclusive session lease.

## Layout

- `src/` — the UI. The fleet, the host diagnosis, the plan digest gate, the
  canary/wave confirmation, and the protocol trace.
- `worker/` — the Cloudflare Worker (`/v1/*`) and the `DemoLease` Durable
  Object. It holds the cookie token, the one-session lease, the rate limit, and
  the Render cold-start state machine.
- The public CI builds `site/demo` and typechecks the Worker. The Pages workflow
  deploys the UI under `/demo/` once the live demo is enabled.

## Local development

Start the demo service (`server/demo`) against a lab Engine:

```powershell
$env:ENGINE_URL = "http://127.0.0.1:18080"
$env:ENGINE_API_KEY = "dev-key"
$env:DEMO_DEV = "1"
$env:DEMO_ADDR = ":18092"
go run ./server/demo/cmd/relando-demo-svc
```

Then either call the service directly:

```powershell
Copy-Item .env.example .env.local
# set VITE_DEMO_API=http://localhost:18092
npm install
npm run dev
# http://localhost:5174/demo/
```

or exercise the production path with the Worker:

```powershell
cd worker
Copy-Item .dev.vars.example .dev.vars
npm install
npm run dev
# VITE_DEMO_API=http://localhost:8787
```

The Worker's `.dev.vars` must point `DEMO_SERVICE_URL` at the service. The local
UI is served under `/demo/` because Vite uses `base: "/demo/"`.

## Worker deploy

The Worker is a separate Cloudflare deployment from the Pages site:

```powershell
cd site/demo/worker
npm ci
npx wrangler secret put SESSION_SECRET
npx wrangler secret put DEMO_SERVICE_SECRET   # same value as Render
npx wrangler deploy
```

`wrangler.jsonc` binds the SQLite-backed `DemoLease` Durable Object, sets
`demo-api.relando.fatter.dev` as the custom domain, and lists the allowed
origins. Set `DEMO_SERVICE_URL` to the Render service URL (default
`https://relando-demo.onrender.com`). The Worker is on the Workers Free plan:
the lease uses the SQLite Durable Object storage and the UI polls every 3s.

## Session semantics

- One exclusive session at a time, ten minutes; the cookie is an HMAC-signed
  lease token (`HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS).
- `POST /v1/session` returns `202 starting`, `200 ready`, or `409 busy`; the
  Durable Object alarm wakes the Render free service and starts the cycle.
- `POST /v1/confirm` passes the exact `expectedDigests` to the Engine; the
  demo service rejects hosts outside the current cycle.
- `POST /v1/reset` restarts the scenario (max three per session);
  `POST /v1/end` closes the release and frees the lease.
