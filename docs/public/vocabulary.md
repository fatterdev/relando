# Vocabulary and admission

Relando separates **what a parameter means** (the vocabulary) from **who may
supply it** (provider admission) and **what an executor may consume** (contract
gates). The vocabulary is versioned, optionally signed, and enforced at publish
and observation time; nothing is inferred optimistically.

## Parameter contracts

A parameter contract is identified by `(id, schemaVersion)`. It declares:

| Field | Meaning |
|---|---|
| `type` | Value type (string, number, boolean, structured) |
| `unit` / `domain` | Optional value unit and domain |
| `scope` | Host / instance / endpoint scope |
| `cardinality` | One value or a set |
| `sensitivity` | How the value is handled and redacted |
| `writeAuthority` | Whether a probe may only read, or a handler may write |
| `freshness` | How long an observation stays usable |
| `endpointKinds` | Endpoint kinds the parameter can target |
| `kind` / `owner` / `lifecycle` | Classification, owner seat, and lifecycle state |

Aliases are document-level, with a managed `from → to` lifecycle; they are not
a per-contract field. Contracts are immutable. Changing a contract means a new
`schemaVersion`; a `v+1` admission auto-deprecates the previous version and
records `replacedBy`.

## Catalog revisions

The vocabulary is served as a canonical document with a stable digest:

- `GET /api/rm/v1/catalog/revisions` lists retained revisions.
- `GET /api/rm/v1/catalog/revisions/{digest}` returns one revision.
- `POST /api/rm/v1/catalog/revisions/{digest}/activate` activates it (`admin`,
  audited, invalidates the fleet snapshot).

There is exactly one active revision. The Engine seeds the embedded floor at
startup as `source: migration` and never overrides an operator's active
revision. If the stored revision is missing or corrupt, the Engine serves the
whole floor (`source: floor`) and logs it once. `/parameters` and
`/hosts/{id}/parameters` report `revision`, `source`, and `floorVersion`.

The floor is the built-in baseline vocabulary. A v2 Agent that does not match
the served vocabulary is fenced globally; a v3 Agent is fenced per parameter,
so an unknown contract excludes only that step.

## Admission state machine

Parameter contracts:

```text
proposed → in_review → admitted → deprecated → retired
      ↘ rejected
      ↘ withdrawn
```

Provider edges:

```text
proposed → admitted → revoked
```

Rules:

- **Owner gate.** Admission transitions require a human `publish` identity that
  is listed in `ENGINE_CATALOG_OWNERS` (the `seat:catalog-owner` seat). When the
  variable is unset, no owner is configured and only `admin` may override.
  Machine keys are denied. `admin` overrides are audited.
- **Document rebuild.** A transition rebuilds the active document from all
  admission rows, appends and activates a `source: admission` revision, and
  writes the audit event in one transaction.
- **Immutable contracts.** An admitted contract cannot be edited in place; a
  new `schemaVersion` is required.
- **Auto-deprecation.** Admitting `v+1` deprecates `v` with `replacedBy`.
- **Impact before retire.** Retiring a contract requires an impact digest.
  If the impact is stale or missing, the transition is rejected unless forced
  with the matching digest.
- **Providers.** A proposed provider edge is inert. An admitted edge is
  selectable by probe resolution. A revoked edge fails closed.

APIs:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/catalog/admissions` | Admission queue (`?state=` filter) |
| `GET` | `/catalog/admissions/{parameterId}/{schemaVersion}` | Detail with providers, `usedBy`, audit |
| `POST` | `/catalog/admissions/{parameterId}/{schemaVersion}/transition` | Parameter transition |
| `POST` | `/catalog/proposals` | Propose a contract |
| `POST` | `/catalog/providers/{parameterId}/{schemaVersion}/{packId}/{rev}/transition` | Provider edge transition |

## Publish and observation gates

Admission is enforced at the edges, not just in the UI:

- **Executor contracts.** Executor `requires`, `consumes`, and `produces` must
  reference admitted contracts. Deprecated, retired, or unknown contracts are
  precise `422` errors.
- **Pin/observation/publish.** A pack may *propose* an unknown `provides`
  contract; the pack and the proposed edge commit atomically. Observations
  from a revoked provider are rejected. A pin whose provider edge is missing
  fails closed.
- **Reasons.** The additive ineligible reasons are
  `parameter-not-admitted`, `parameter-deprecated`, `parameter-retired`,
  `provider-not-admitted`, and `provider-revoked`.

## Per-parameter Agent fence

Agents report `probeApi 3` and a `knownParameters` set: the sorted,
de-duplicated `(id, schemaVersion)` pairs they know, capped at 1024 with a
`truncated` flag.

- A host is fenced **per parameter**: an unknown contract yields
  `agent-vocabulary-unknown` with `noProbe` for that request; unrelated steps
  keep working.
- The Agent verifies the `contractDigest` on every probe request. A missing or
  mismatched digest is refused with `vocabulary-contract-mismatch` and no value
  is produced.
- `probeApi 2` Agents keep the v2 global vocabulary fence; the v3 fence is
  additive.

The known set lives in `ObservedState` (no new table), so the fleet pass stays
matcher-only while the per-host pass applies the fences.

## Signed vocabulary supplement

A newer vocabulary can reach Agents without upgrading them:

- The Engine signs the canonical document with `ENGINE_VOCABULARY_SIGNING_KEY`
  using the `relando.vocabulary/v1` domain on the same trust store as packs.
- `GET /api/rm/v1/vocabulary` returns the active revision for diagnostics;
  `GET /api/rm/v1/vocabulary/{digest}` returns any retained revision (`404`
  unknown, `422` non-canonical, `503` when no signing key is configured).
- The Agent fetches lazily with a short deadline and backoff, then verifies
  signature → digest → parse → validation. A rejected document is rejected
  whole.
- Verified revisions are stored in the Agent SQLite (`vocabulary_revision`,
  last three, the embedded floor is never evicted) and re-verified on read.
- The effective vocabulary is `floor ∪ verified supplements`.
- Air-gapped hosts can import a signed document with
  `relando-agent vocabulary import --file` or `AGENT_VOCABULARY_IMPORT`.

An unknown parameter remains fenced even with a supplement; a supplement only
adds knowledge, it never bypasses admission.

## Why this exists

The core is intentionally incomplete and platform-neutral. Products add
parameters, providers, executors, and probes through extension packs; the
control plane decides which contracts and providers are real, and every Agent
knows exactly what it is allowed to evaluate. Without this layer, adding a
vendor binding would silently change plan semantics for every host.
