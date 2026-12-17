# Operations

This page describes the operator surfaces in the Portal, the fleet signals the
Engine projects, and the control actions available by role. The Portal is a
first-class part of the product: it is where operators see what each host should
be, why it is not there yet, and what to do about it.

API paths below are relative to `/api/rm/v1`.

## Access and roles

Operators sign in through OIDC (Portal session with code+PKCE) or, in lab mode,
the lab key. The Engine exposes the authenticated identity and effective roles
at `GET /me`; the Portal derives every control action from that identity, never
from a request body.

| Role | Capability |
|---|---|
| `fleet` | Read fleet, diagnosis, history, parameters, packs, and the admission queue |
| `publish` | Author catalog entries, releases, parameters, providers, packs |
| `ops` | Confirm plans/jobs, transitions, OpsJobs, host keys |
| `admin` | Everything, including catalog revision activation |

`admin` implies all roles. Read-only roles see the same data but the control
buttons are hidden and the API rejects the action. Operator control actions
(confirmations, transitions, host keys, OpsJobs) require `ops` (or `admin`);
authoring requires `publish`; revision activation requires `admin`.

## Fleet

The Fleet page is the default view: one row per host, with live updates over
SSE (`/fleet/stream`, 2 s cadence) and a REST snapshot (`/fleet`).

### Segments

| Segment | Meaning |
|---|---|
| **Attention** | Any state that needs a human: failed, stale, ineligible, pending confirm, stuck progress, silent host |
| **Satisfied** | The host has no plan and its release requirements hold |
| **Partial** | Some steps are done, some remain |
| **Collecting** | The host is waiting for read-only probe inputs |
| **Missing** | The host has no observed state yet |
| **Pending confirm** | A gated plan (P14) waits for operator confirmation |
| **Queued** | Steps are queued behind the install lease |
| **Active** | A step is installing |
| **Failed** | The last terminal job failed; the reason stays visible |
| **Ineligible** | The host is excluded by a predicate, with a reason |
| **Stale** | The last observed state is older than the stale threshold |
| **Silent** | The Agent has not polled within the liveness window |
| **Never** | A registered host has never reported |
| **Polling only** | The Agent polls but does not report health (older build or `AGENT_HEALTH=0`) |
| **Progress stuck** | A step has been installing without progress beyond the threshold |

State segments map to `?state=` and liveness segments to `?liveness=` on
`GET /fleet` and `/fleet/stream` for automation; stale and progress-stuck are
Portal-side views over the same snapshot.

### Columns and actions

- **State**, **Health**, **Progress**, **Plan**, **Needs confirm**, **Last
  seen**, **Reason**.
- Search by host id, sort by host/state/plan length/last seen.
- **Batch confirm** (`POST /fleet/confirm`) confirms every selected host whose
  plan needs confirmation, using the Engine-resolved `planDigest`; non-gated
  hosts are skipped. It is `ops`-only.
- **Release filter** scopes the fleet to one release. The filtered view omits
  the per-host `releaseId` (the filter is the context).
- A row links to **Diagnosis** for that host.

The fleet pass is read-only: `GET /fleet`, `/fleet/stream`, `/parameters`, and
the `?release=` drill-down never write. State changes happen on the per-host
`/due`, report, and control paths.

## Diagnosis

Diagnosis is the per-host drill-down (`/diagnosis?host=<id>`). It answers *why
is this host not satisfied?* without reading logs.

| Section | Content |
|---|---|
| **Parameter coverage** | Every parameter the plan needs, its value/observation age, the provider that supplied it, and missing/stale markers |
| **Desired vs observed state** | Dimensions, applied entries, platform, endpoints, and the diff that drives eligibility |
| **Ineligible reasons (P16)** | The predicate that excluded the host and the exact failing clause |
| **Collection** (`#collection`) | Requirements (provider, endpoint, reason, blocking entries), collecting entries, the informational digest, and the transition timeline |
| **Health** (`#health`) | Heartbeat age, tick lag, queue depth, lease, current step, last error, probe health, disk, SQLite, clock skew, capabilities |
| **Self-update** (`#self-update`) | Phase, from/to version, staged hash, result, rollback state |
| **Plan steps** | The ordered `entryId@rev` plan with per-step state and digests |
| **Active install jobs** | Lease holder, step, progress, error, compensation status |
| **Pending OpsJobs** | Operator jobs waiting for confirmation or a transition |
| **Enabled extension packs** | Pinned packs, revs, signatures, admission badges |
| **Execution history & diagnostics** | Install/Ops job history, terminal reasons, evidence references |
| **Audit trail** | Control-plane events for the host, with the server-derived actor |

The Collection block scrolls into view when the URL carries `#collection`; the
Fleet collecting badge links there directly.

## Publish

Publish has four tabs. All authoring is `publish`; revision activation is
`admin`.

### Catalog

Author one immutable `CatalogEntry` revision at a time:

- `entryId`, `family`, `when`/`requires` predicates, `offerMode`, `startMode`,
  `executorRef`, params, artifact, optional `replaces`;
- browser-hashed artifact upload (the content hash is computed before upload);
- **Preview fleet impact** (`POST /catalog/entries/preview`) shows a dry-run
  across the current fleet before publishing;
- a revision can be disabled (`POST /catalog/entries/{id}/revs/{rev}/disable`)
  without rewriting history.

### Releases

- Open a Release campaign requiring entries/predicates.
- **Preview fleet impact** (`POST /releases/preview`) before opening.
- Policy progression (`PATCH /releases/{id}/policy`) moves the rollout through
  its policy steps; a canary/`fleetCap` wave preserves already-`satisfied`
  hosts.
- Close a release when the campaign is done.

### Parameters

- The active catalog revision, its canonical digest, source (`migration`,
  `admission`, `floor`), and floor version.
- The admission queue: `proposed → in_review → admitted → deprecated →
  retired`, plus `rejected`/`withdrawn`; provider edges
  `proposed → admitted → revoked`.
- Transition actions, impact digest, `usedBy`, and per-contract audit.
- Retiring a contract requires an impact assessment unless forced with a
  matching digest.

### Providers

The provider edges that observations are allowed to use. A proposed edge is
inert; an admitted edge can satisfy probe requests; a revoked edge fails closed.

## Gallery

The Extension Gallery is a control-plane index, not a marketplace:

- upload/register a `relando.ext/v1` pack asset (content-addressed);
- inspect the indexed manifest (`provides`, handlers, probes, executor engines),
  trust/signature state, and admission badges;
- pin a revision for the fleet; Agents resolve enabled/pinned packs lazily per
  step and fail closed on disabled/unpinned `ext.*` assets;
- disable a pin without deleting the asset.

## Ops

OpsJobs are operator-dispatched work, separate from product-catalog delivery
(P10):

- dispatch prefers an executor/pack Apply; archive+entrypoint is an escape
  hatch — the Portal never dispatches arbitrary PowerShell or SQL;
- recent jobs are listed newest-first (`GET /ops`);
- a job detail shows state, exit code, error, evidence references, and the
  allowed transitions (`ops` only);
- the self-update job (`exec.self_update`) is a signed two-phase OpsJob with
  health verification and rollback.

## Settings

- Authenticated subject, audit actor, auth mode.
- Engine base URL used by the Portal.
- Host key management: issue, rotate, revoke per-host machine keys
  (`rmk_…`); a key is bound to its host.

## Host enrollment

1. Issue a per-host machine key for the host id (Settings or the API).
2. Start the Agent with `ENGINE_URL`, `HOST_ID`, and `AGENT_KEY_FILE` pointing
   at the credential file.
3. The Agent reports `ObservedState`; the host appears in Fleet (Missing until
   the first report).
4. Publish/open the release that applies to the host.
5. If the plan is gated, confirm it in Fleet/Diagnosis; otherwise the Agent
   applies it unattended.

## Investigating a host

1. Fleet → find the host (use Attention or the failing segment).
2. Diagnosis → read **Ineligible reasons** or **Collection** first; most "not
   updating" cases are a predicate or a missing observation, not an Agent bug.
3. Check **Health** for a silent/stuck Agent before blaming the plan.
4. Read **Plan steps** and **Active install jobs** for the exact failing step
   and its terminal reason.
5. Use **Execution history** and **Audit trail** for who changed what and when.
6. Re-run by confirming a new plan or dispatching an OpsJob; a failure stays
   visible until a later job succeeds.
