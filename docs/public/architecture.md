# Architecture

## Control and data flow

```mermaid
flowchart LR
  op[Operator / Portal] --> eng[Engine]
  eng -->|catalog, releases, plans, jobs| agent[Agent]
  agent -->|ObservedState, health, progress, observations, job transitions| eng
  agent -->|pull artifacts, executors, packs| eng
  eng -->|blob/object store + DBMS tables + graph| store[(Control plane)]
```

The Engine is the only control-plane writer. The Agent is the only writer of its
local SQLite state. The Portal reads the Engine API; it does not talk to Agents.

## Control-plane storage

The control plane is vendor-neutral by design:

- **Blob/object store** — artifact bytes, addressed by content hash.
- **DBMS tables** — catalog entries, releases, hosts, jobs, observations, audit.
- **Portable graph** — node/edge tables for catalog topology (requirements,
  replacements, dependencies), so the store is not tied to a graph vendor.
- **Agent SQLite** — the Agent's authoritative journal, plan cache, lease,
  observations, and verified vocabulary revisions.

The Server DBMS is an operator choice; migrations live in the repository and
the logical schema is documented separately from any vendor DDL.

## Protocol properties (P1–P16)

These are the product-level invariants. They are not implementation phases.

| Id | Property | Meaning |
|---|---|---|
| P1 | Compatibility | The Agent can serve clients/catalogs that still speak legacy progressive journals during the bridge period. |
| P2 | Single engine | One matching machine for product, platform, and runtime packages; no second “accessories” cursor. |
| P3 | Desired-state | An entry is eligible iff its `when` and `requires` predicates hold on `ObservedState`. |
| P4 | Immutable artifact | Every delivery references entry id + revision/hash; changing bytes requires a new rev or a `replaces` row. |
| P5 | Release AND | A host is *satisfied* for a Release iff every requirement holds. |
| P6 | Single install | Per host, at most one job is `installing` (including post-reboot resume). |
| P7 | Pending ≠ active | `pending-confirm` does not occupy the install slot. |
| P8 | Confirm → queue | Confirming a plan/job enqueues steps behind any current install; no preempt. |
| P9 | Fail-closed schema | Unknown requirement/kind/predicate is not eligible; a Release is never silently satisfiable. |
| P10 | Ops separated | Ad-hoc jobs are not product-catalog delivery rows. |
| P11 | Audit | Publish, confirm, install, ops: who/when/subject/outcome on the control plane. |
| P12 | Unified catalog | All product lines share one delivery store; publish ownership is seat-only. |
| P13 | Plan per host | Engine and Agent materialize the same ordered plan (matcher simulation until stable, `campaignEntryIds`); the Agent reconciles locally and fails closed on divergence. |
| P14 | Plan confirmation | If the plan has ≥1 gated step (`interactive` or `unattended_after_confirm`), one upfront confirmation bound to the canonical `planDigest` gates the entire plan before step 0. |
| P15 | Agent store | Local Relando state lives in the Agent store (default SQLite beside the process), not in customer product DBs. |
| P16 | Fence + reason | Campaign ∧ license ∧ host predicates ∧ need-in-plan; excluded hosts stay visible in the fleet with a reason. |

## Predicates

`when` and `requires` are boolean documents over `ObservedState` dimensions and
`entryApplied` facts:

- `all` (AND), `any` (OR), and `not` nodes compose recursively;
- evaluation is three-valued: a missing dimension is `unknown`, `not unknown`
  stays `unknown`, and only `true` is eligible;
- an unknown dimension produces an ineligible reason (P16), never an optimistic
  match;
- the grammar is versioned (`schemaVersion` 2); older v1 documents remain valid,
  and a client fails closed on a newer grammar version.

## Plan lifecycle

1. **Observe.** The Agent collects `ObservedState`: dimensions, applied entries,
   probe observations, platform, endpoint identities, known parameter set.
2. **Evaluate.** The Engine builds the per-host plan from the catalog, open
   releases, the host's applied set, observations, and the release selection.
3. **Supply resolution.** Probe-dependent steps are resolved against the
   catalog, provider admission, the pinned packs, and the host's observations;
   missing/stale inputs become a read-only **collection** phase.
4. **Digest.** The ordered plan has a canonical `planDigest`; the effective
   supply lock has a `supplyLockDigest`.
5. **Confirm.** A gated plan blocks as one `pending-confirm` before step 0 until
   an operator confirms the digest (P14). `unattended` plans do not require a
   confirmation.
6. **Execute.** The Agent applies one step at a time under the install lease
   (P6), reporting `installing`/`succeeded`/`failed` and evidence.
7. **Report.** The Agent reports state; the Engine re-evaluates release
   satisfaction and the Portal projects the fleet.

## Determinism

- The plan digest covers the ordered `entryId@rev` sequence and the relevant
  contract digests; identical inputs produce identical digests within a catalog
  revision.
- The supply lock pins parameter contracts, providers, and executor contracts;
  an old lock keeps its digest when newer fields are absent.
- The collection and probe-plan digests are informational and deterministic;
  they do not gate execution.
- Admission never silently rewrites an existing lock; a changed catalog
  produces a new resolution and digest.

## Collection and probes

- A step that needs a parameter without a fresh observation is not executed; it
  enters the **collection** phase with a requirement (parameter, endpoint,
  provider, reason, blocked entries).
- The Engine sends a read-only probe plan to the Agent; the Agent executes the
  declared probes (file/registry/WMI/SQL/command, with capability grants) and
  reports observations.
- Collecting entries are never reported as `ineligible` and are never executed;
  they join the plan when fresh observations arrive.
- Probe kinds and capabilities are validated at publish; unsupported or
  unadmitted providers fail closed.

## Multi-release selection

Each host has a deterministic oldest-matching release queue:

1. the oldest predicate-true release with unfinished work;
2. otherwise the oldest predicate-true release;
3. otherwise the oldest open release.

Campaign, canary/`fleetCap`, pacing, collection, and the release supply lock are
scoped to the selected release. Operators can inspect a host against another
open release with a read-only drill-down; the drill-down never writes.

## Extension packs

- An extension pack is a `relando.ext/v1` bundle (archive) with a manifest
  declaring handlers, ops, probes, and/or executor engines. It may carry an
  Ed25519 signature; trust is enforced when `ENGINE_PACK_TRUST` /
  `AGENT_PACK_TRUST` is configured.
- The Engine indexes the manifest at publish; the Gallery pin enables it
  fleet-wide; the Agent resolves enabled/pinned packs lazily per step.
- A pack's parameter edges are subject to admission: a proposed edge is inert;
  an admitted provider edge is selectable; a revoked edge fails closed.
- The handler host (when enabled) isolates pack execution: AppContainer on
  Windows; namespaces/chroot/seccomp on Linux; default-deny capabilities.

## Identity and roles

- Agents authenticate with per-host machine keys (`rmk_…`) bound to the host;
  keys can be rotated and revoked.
- Operators authenticate through OIDC (Portal session with code+PKCE) or the lab
  key; the role matrix is `fleet`, `publish`, `ops`, `admin`.
- The Engine derives the audit actor from the authenticated identity; a body
  actor is never trusted.
