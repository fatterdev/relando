# Relando product documentation

This directory is the product documentation for the public repository. It
describes the protocol, the Server (Engine + Portal), the Agent, the operational
surfaces, and the security model. It is written for operators, integrators, and
contributors; internal development plans are not published here.

## Demo

The public demo source is in [server/demo](../../server/demo/README.md) (Go
service) and [site/demo](../../site/demo/README.md) (React UI + Cloudflare
Worker/Durable Object). The free-tier live sandbox is enabled after the private
deployment wiring (Neon, Render, Cloudflare Worker) and the smoke steps; the
source and the CI build are public, the deployment configuration is not.

## Reading order

1. [Product overview](product.md) — what Relando is and why it exists.
2. [Architecture](architecture.md) — actors, protocol properties, plan
   lifecycle, entities, determinism.
3. [Operations](operations.md) — Portal surfaces, fleet signals, diagnosis,
   publish, Gallery, Ops.
4. [Vocabulary and admission](vocabulary.md) — parameter contracts, catalog
   revisions, per-parameter fence, signed runtime supplement.
5. [Security](security.md) — trust model, signatures, high-risk grants,
   secrets, audit.
6. [Release and verification](release.md) — release assets, signing modes,
   Windows ZIP, Ed25519, checksums, containers, upgrade/rollback.
7. [Verify a release](verify.md) — copy-paste verification: SHA-256,
   Authenticode when signed, GitHub attestations, cosign bundles and images,
   Ed25519 self-update, extension packs, trust keys.
8. [Quick start](quickstart.md) — build and run the Engine, Portal, and Agent
   from source.

## Conventions

- **Server** is the control plane: **Engine** (API, catalog, plans, jobs, audit)
  plus **Portal** (operator UI).
- **Agent** is the on-host process that observes, obtains a plan, verifies it
  locally, applies it, and reports.
- **CatalogEntry**, **Release**, **InstallJob**, **OpsJob**, **Executor**,
  **Op**, and **Extension pack** are the core product objects.
- Protocol properties are named **P1–P16**; they are the product-level
  invariants, not implementation phases.
- The core is platform-neutral: vendor/tool/device bindings belong in params,
  host handlers, extension packs, or examples.

## Product status

The first public release is **v1.0.0**. The runtime covers the P1–P16 protocol
properties, including parameter admission and vocabulary, fleet-scale planning,
collection and host probes, fleet operations (health, progress, compensation,
self-update), and the signed vocabulary supplement.
