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
- **Local authority.** The Agent owns its SQLite journal, verifies artifacts and
  signatures locally, and never applies a plan the Engine did not produce.
- **Operational visibility.** The Portal shows fleet state, liveness, progress,
  collection, ineligible reasons, history, and self-update status.
- **Extensible by design.** Executors and ops are first-class, content-addressed
  assets; extension packs can add ops, handlers, probes, and executor engines
  without changing the core vocabulary.
- **Supply-chain trust.** Packs, vocabulary documents, and the Agent self-update
  are Ed25519-signed with the same trust store; Windows binaries are
  Authenticode-signed when a code-signing certificate is configured, and the
  release manifest records the status. Release files also carry SHA-256
  checksums, GitHub artifact attestations, and Sigstore cosign bundles;
  container images are cosign-signed with SBOM/provenance attestations.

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
- Signed two-phase Agent self-update with health probe and rollback.
- Parameter admission: contracts, provider edges, catalog revisions,
  per-parameter vocabulary fence, and a signed runtime supplement (offline
  import supported).
- Per-host machine keys, OIDC/lab-key Portal sessions, role matrix, audit.

## Documentation

| Doc | Content |
|---|---|
| [Product overview](docs/public/product.md) | What Relando is and how the pieces fit |
| [Architecture](docs/public/architecture.md) | Actors, protocol properties, plan lifecycle, entities |
| [Operations](docs/public/operations.md) | Portal surfaces, fleet signals, diagnosis, publish, ops |
| [Vocabulary and admission](docs/public/vocabulary.md) | Parameter contracts, catalog revisions, per-parameter fence, signed supplement |
| [Security](docs/public/security.md) | Trust model, signatures, high-risk grants, secrets, audit |
| [Release and verification](docs/public/release.md) | Release assets, signing modes, Windows ZIP, Ed25519, checksums, containers |
| [Verify a release](docs/public/verify.md) | Checksums, Authenticode when signed, attestations, cosign, Ed25519, packs |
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
self-update), and the signed vocabulary supplement.

## Code signing policy

The Windows binaries (`relando-agent.exe`, `relando-handler-host.exe`,
`relando-agent-updater.exe`) are Authenticode-signed when a code-signing
provider is configured for the release. **v1 releases ship them unsigned by
default** (`signing: none`): the release manifest records `signed: false` and
`authenticode: NotSigned`, and the files are covered by SHA-256 checksums
(`SHA256SUMS`), the Ed25519 self-update signature, GitHub artifact attestations,
and Sigstore cosign bundles. Windows SmartScreen and antivirus warnings are
expected for unsigned binaries; do not disable security controls to run a
download. The Windows distribution is the ZIP bundle
`relando-agent-windows-amd64-<version>.zip`.

The Relando Ed25519 release key signs the Agent self-update content hash,
extension packs, and vocabulary documents (`relando.agent/v1`,
`relando.ext/v1`, `relando.vocabulary/v1`). The trust layers are independent.
Container images are signed with cosign keyless and pinned by digest.

The SignPath Foundation application for v1.0.0 was not approved because the
project is still early; the project may reapply after broader adoption.
Relando does not claim SignPath Foundation signing. See
[CODE_SIGNING.md](CODE_SIGNING.md) and
[docs/public/verify.md](docs/public/verify.md).

- Author/Committer: [@fatterdev](https://github.com/fatterdev)
- Reviewer: [@fatterdev](https://github.com/fatterdev)
- Approver: [@fatterdev](https://github.com/fatterdev)

The project is maintained by a solo maintainer for now; a second approver will
be added when the project stabilizes. See [CODE_SIGNING.md](CODE_SIGNING.md)
for the full policy, verification commands, and installation/removal
instructions.

## Security

Please report vulnerabilities privately via the repository's Security tab; see
[SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).
Attribution notices live in [NOTICE](NOTICE). The Relando name, logo, and
wordmark are excluded from the license grant; do not use them beyond descriptive
or attributive fair use.
