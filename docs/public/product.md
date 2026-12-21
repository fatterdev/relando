# Product overview

Relando is a **desired-state update protocol** for product fleets. It answers
one question continuously: *what should this host be, and what is the smallest
verified sequence of steps that takes it there?*

The name is an acrostic of **Release: Express.Laws AND Obtain_plan**; the public
tagline is **Desire the state.**

## The problem

Fleet update tooling usually mixes three different things:

- a **desired state** (which product/version/configuration a host should have);
- an **installer** (vendor-specific scripts, SQL batches, packages);
- an **operator dashboard** that reports what happened after the fact.

That mix makes updates non-deterministic, hard to audit, and hard to extend
without adding another installer type or another state machine.

Relando separates them:

- the **catalog** describes eligible entries and their predicates;
- the **Engine** computes a deterministic per-host plan;
- the **Agent** verifies and applies the plan locally;
- the **Portal** reports the fleet and lets operators act on plans, jobs, and
  ops.

## Actors

| Actor | Responsibility |
|---|---|
| **Server / Engine** | Catalog and releases, per-host plans, supply locks, artifact metadata, admission, jobs, audit, fleet API |
| **Server / Portal** | Fleet reporting and control, Diagnosis, Publish, Gallery, Ops, Settings |
| **Agent** | Observe → obtain plan → confirm if needed → execute → report; local SQLite state |

The Server is self-hosted. Agents run on the hosts; the Server never opens an
interactive shell on a host. The Agent pulls a plan, verifies it, and applies
only catalogued steps or explicitly dispatched OpsJobs.

## Core objects

| Object | Meaning |
|---|---|
| **CatalogEntry** | One immutable delivery revision: family, predicates, executor, params, artifact, optional `replaces`. |
| **Release** | A campaign that requires a set of entries/predicates; a host is *satisfied* when every requirement holds. |
| **InstallJob** | The execution record for one planned step: `pending-confirm`, `queued`, `installing`, `succeeded`, `failed`, `cancelled`. |
| **OpsJob** | An operator-dispatched job (executor/pack Apply preferred; archive+entrypoint is an escape hatch). |
| **Executor** | A first-class, content-addressed apply asset (`id`/`rev`/hash); the core engine is a generic statement/op batch. |
| **Op** | A named operation inside an executor program or an extension handler. |
| **Extension pack** | A `relando.ext/v1` bundle (optionally Ed25519-signed) that can add ops, handlers, probes, and executor engines. |

## Lifecycle

1. **Publish** a `CatalogEntry` revision and open a `Release`.
2. The Engine computes the **plan** for each host from its observed state and
   the release campaign.
3. If the plan has a gated step (`interactive` or `unattended_after_confirm`),
   the whole plan waits in `pending-confirm` until an operator confirms the
   canonical `planDigest` (P14).
4. The Agent obtains `/due`, reconciles the plan locally (P13), and applies one
   step at a time (P6). Each step reports `installing`/`succeeded`/`failed` and
   its evidence.
5. The Agent reports `ObservedState`; the Engine re-evaluates release
   satisfaction and the Portal shows the fleet.
6. Failures stay visible with a reason. The Agent may run a declared recovery
   step (compensation) and records the evidence on the same job.

## Fleet operations

The Portal is a first-class operational surface, not an afterthought:

- **Fleet** — state, liveness, progress, collection, stale/job-stuck signals,
  release filters, batch confirm, dry-run impact previews.
- **Diagnosis** — desired vs observed diff, parameter coverage, collection
  requirements, health heartbeat, step progress, history, audit, self-update.
- **Publish** — catalog entries, releases, policy, parameters/providers,
  admission queue.
- **Gallery** — extension packs, trust/signature, pin/enable, admission badges.
- **Ops** — OpsJobs, evidence, transitions, self-update.
- **Settings** — connection, roles, lab keys, UI preferences.

## Extension model

- Executors and ops are **assets**, not an enum of installer types.
- A pack can add ops, handlers, probes, and executor engines; the Agent resolves
  enabled/pinned packs lazily per step.
- Core IDs are platform-neutral (`exec.*`, op names, capabilities). A vendor,
  tool, or device binding belongs in params, a host handler, a pack, or an
  example.
- The core is intentionally incomplete: extension packs are the supported way to
  add product-specific behavior.

## Trust and safety

- Content-addressed artifacts; immutable entry revisions (P4).
- Ed25519 pack signatures, signed vocabulary revisions, and a signed two-phase
  self-update, all using the same host trust store.
- Release integrity: SHA-256 checksums, GitHub artifact attestations, and
  Sigstore cosign bundles for release files; cosign keyless signatures with
  SBOM and provenance attestations for container images. Windows binaries are
  Authenticode-signed when a code-signing provider is configured; v1 releases
  ship unsigned by default. See [verify.md](verify.md).
- Default-deny Agent capabilities; high-risk grants require an explicit owner
  sign-off for the exact pack/rev/host scope.
- Fail-closed predicates, provider admission, probe kinds, and vocabulary
  contracts.

## Non-goals

- Not a generic configuration-management or infrastructure-as-code tool: Relando
  manages *product desired state* per host.
- Not locked to a DBMS or blob vendor: the control plane is portable (object
  store + DBMS tables + a portable graph).
- Not a marketplace: the Gallery is a control-plane pin index.
- Not a push installer: Agents pull plans, verify locally, and stay
  journal-authoritative on their own host.
