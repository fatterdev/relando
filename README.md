# Relando

**Desire the state.**

Relando is an open-source **desired-state update protocol** for product fleets.
It keeps a Server (Engine + Portal) and an on-host Agent in agreement about the
state each host should reach, and lets the Agent apply only the steps that are
actually needed.

```text
CatalogEntry + Release  ──►  Engine plan  ──►  Agent observe/verify/apply  ──►  report
        (desired)              (per host)          (local, fail-closed)        (fleet view)
```

## Why Relando

- **Desired state, not scripts.** A host is eligible only when its `when` and
  `requires` predicates hold on the observed state; the plan is recomputed on
  every check.
- **Deterministic plans.** The Engine and the Agent materialize the same ordered
  plan and reconcile it locally (`planDigest`); a gated plan needs one upfront
  confirmation before step 0 (P14).
- **Local authority.** The Agent owns its SQLite journal, verifies artifact
  digests locally, and never applies a plan the Engine did not produce.
- **Operational visibility.** The Portal shows fleet state, liveness, progress,
  collection, ineligible reasons, history, and self-update status.
- **Extensible by design.** Executors and ops are first-class, content-addressed
  assets; extension packs can add ops, handlers, probes, and executor engines
  without changing the core vocabulary.
- **Verifiable by design.** Artifacts are content-addressed and checked locally;
  releases carry SHA-256 checksums, attestations, and Ed25519 signatures for
  packs, vocabulary, and self-update. See [CODE_SIGNING.md](CODE_SIGNING.md).

## Actors

| Actor | Role |
|---|---|
| **Server / Engine** | Catalog and releases, per-host plans, supply locks, artifact metadata, admission, audit, fleet API |
| **Server / Portal** | Fleet reporting and control, Diagnosis, Publish, Gallery, Ops, Settings |
| **Agent** | Observe → obtain plan → confirm if needed → execute → report; local SQLite state |

## Features

- Unified product catalog with `CatalogEntry` revisions and `Release` campaigns.
- Predicate grammar v2 (`all`/`any`/`not`, tri-state fail-closed evaluation).
- Strict P14 plan confirmation bound to `planDigest` + `supplyLockDigest`.
- Collection phase: read-only probes gather missing/stale inputs before a step
  can plan.
- Executor + Op model: generic statement batches, WASM executors, and extension
  packs; OpsJobs for operator dispatch.
- Fleet operations: states, liveness, step progress, compensation evidence,
  release flow, batch confirm, dry-run previews.
- Agent health heartbeat and step-level progress, separate from execution.
- Two-phase Agent self-update with health probe and rollback.
- Parameter admission: contracts, provider edges, catalog revisions,
  per-parameter vocabulary fence, and a runtime vocabulary supplement (offline
  import supported).
- Per-host machine keys, OIDC/lab-key Portal sessions, role matrix, audit.

## Documentation

| Doc | Content |
|---|---|
| [Product overview](docs/public/product.md) | What Relando is and how the pieces fit |
| [Architecture](docs/public/architecture.md) | Actors, protocol properties, plan lifecycle, entities |
| [Operations](docs/public/operations.md) | Portal surfaces, fleet signals, diagnosis, publish, ops |
| [Vocabulary and admission](docs/public/vocabulary.md) | Parameter contracts, catalog revisions, per-parameter fence, supplement |
| [Security](docs/public/security.md) | Trust model, capabilities, secrets, audit |
| [Release and verification](docs/public/release.md) | Release assets, checksums, containers, verification |
| [Verify a release](docs/public/verify.md) | Checksums, attestations, cosign, Ed25519, packs |
| [Quick start](docs/public/quickstart.md) | Build and run the Engine, Portal, and Agent from source |

## Quick start

See [docs/public/quickstart.md](docs/public/quickstart.md). In short:

```bash
go run ./server/engine/cmd/engine     # Engine (PostgreSQL + S3-compatible store)
cd server/portal && npm ci && npm run dev
AGENT_ONCE=false go run ./agent/cmd/agent   # Agent (ENGINE_URL, HOST_ID, AGENT_DB_PATH)
```

## Status

The first public release is **v1.0.0**. The runtime covers the P1–P16 protocol
properties end to end, including parameter admission/vocabulary, fleet-scale
planning, collection/probes, fleet operations (health, progress, compensation,
self-update), and the vocabulary supplement. Maintained by
[@fatterdev](https://github.com/fatterdev).

## Verification and signing

Release files carry SHA-256 checksums, GitHub artifact attestations, and
Sigstore cosign bundles; the Agent self-update, packs, and vocabulary
documents are Ed25519-signed. Windows binaries ship unsigned in v1
(`signing: none`) unless a certificate is configured; expect SmartScreen/AV
warnings. The full policy, the v1 signing status, and verification commands
are in [CODE_SIGNING.md](CODE_SIGNING.md) and
[docs/public/verify.md](docs/public/verify.md).

## Security

Please report vulnerabilities privately via the repository's Security tab; see
[SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).
Attribution notices live in [NOTICE](NOTICE). The Relando name, logo, and
wordmark are excluded from the license grant; do not use them beyond descriptive
or attributive fair use.
