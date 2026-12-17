# Relando Portal

React 19 + TypeScript + Vite control room for the **Server Portal**. The Portal
reads the Engine API and never talks to Agents; it is where operators see what
each host should be, why it is not there yet, and what to do about it.

**IA:** Fleet · Diagnosis · Publish · Gallery · Ops · Settings
**Tagline:** `Desire the state.`

## Capabilities

- **Fleet** — live SSE reporting, search, sortable columns, pagination, and
  state/liveness/attention filters, plus **Batch Confirm**
  (`POST /api/rm/v1/fleet/confirm`) that confirms every selected host whose plan
  is gated.
- **Diagnosis** — desired-vs-observed state diff, ineligible reasons (P16),
  collection requirements and transition timeline, health and self-update
  panels, upfront `Confirm Plan` bound to `planDigest`, `InstallJob`
  `exitCode`/`errorMessage` telemetry, and full host audit/job history.
- **Publish** — browser-hashed `<ArtifactDropzone />` (WebCrypto SHA-256),
  complete `CatalogEntry` authoring (`whenDoc`, `requiresDoc`, `advancesDoc`,
  `replaces`, `paramsDoc`) with a recursive ALL/ANY/NOT predicate tree editor and
  validated JSON preview, **dry-run fleet impact previews**, emergency revision
  `Disable`, and live Release policy progression
  (`PATCH /api/rm/v1/releases/{id}/policy`).
- **Gallery** — control-plane `ext.*` asset upload, immutable registration, and
  fleet pin/enable toggle.
- **Ops** — `OpsJob` dispatch (`executorRef` preferred, hashed zip + entrypoint
  escape hatch) and an inline execution evidence viewer.
- **Settings & RBAC** — `GET /api/rm/v1/me` identity card, `<RequireRole>` route
  guards, `X-Relando-Lab-Role` narrowing for lab keys, and `ops`-only per-host key
  issue/rotate/revoke.
- **Sign-in** — OIDC authorization code + PKCE through the Engine
  (`/api/rm/v1/auth/login`) or the lab-key form; the Engine issues an HttpOnly
  `rm_session` cookie and a readable `rm_csrf` token. No API key is stored in
  `localStorage`.

Each surface is described in
[Operations](../../docs/public/operations.md); the role matrix and audit model are
in [Security](../../docs/public/security.md).

## Dev

The Engine must be reachable at `http://127.0.0.1:8080` (or wherever
`VITE_ENGINE_PROXY` points). Vite proxies `/api` and `/healthz`.

```powershell
cd server/portal
npm ci
npm run dev
```

Open <http://127.0.0.1:5173> → **Sign in** (lab key: `dev-key` by default) →
**Fleet**. The Vite proxy keeps `/api` same-origin, so the session cookie and the
CSRF double-submit work in development.

For OIDC in Vite dev, set
`ENGINE_OIDC_REDIRECT_URL=http://127.0.0.1:5173/api/rm/v1/auth/callback` on the
Engine and register that URL on the OIDC client; otherwise use the lab-key form.
A different Engine port only needs
`$env:VITE_ENGINE_PROXY = "http://127.0.0.1:18080"` before `npm run dev`.

## Build

```powershell
npm run build   # tsc --noEmit && vite build
npm run preview
```

The typed API client in `src/lib/api.gen.ts` is generated from the repository's
OpenAPI document:

```powershell
npm run gen:api   # contracts/openapi-v0.yaml → src/lib/api.gen.ts
```

## Live fleet feed

- `EventSource` connects to `/api/rm/v1/fleet/stream` with the HttpOnly session
  cookie (`SSE live`); no query token is needed for the Portal.
- `POST /api/rm/v1/fleet/ticket` remains available for non-cookie clients
  (`EventSource` cannot send `Authorization` headers).
- Automatically falls back to 2 s `GET /api/rm/v1/fleet` polling if `EventSource`
  is disabled or unavailable.

## Where to read more

- [Quick start](../../docs/public/quickstart.md) — run Engine, Portal, and Agent
  from source.
- [Operations](../../docs/public/operations.md) — every surface, signal, and action.
- [Architecture](../../docs/public/architecture.md) — plan lifecycle and protocol
  properties.
- [Vocabulary and admission](../../docs/public/vocabulary.md) — parameters,
  providers, and catalog revisions.
