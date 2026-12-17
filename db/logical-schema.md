# Logical schema (`rm`)

Cloud-agnostic sketch of the control-plane model. Types are indicative; map them
to the chosen DBMS. The reference PostgreSQL migrations live in
`server/engine/migrations/` and use the `rm` schema with snake_case columns — the
logical names here are the contract, the physical names are the mapping.

Artifact bytes are never stored here: every row that needs bytes carries a
`ContentHash` into the blob/object store (P4).

## SchemaInfo

| Column | Notes |
|--------|-------|
| Key | e.g. `catalogSchemaVersion` |
| Value | string/int |

## Node-like tables

### CatalogEntry

`(EntryId, Rev)` PK. Columns: Family, WhenDoc, RequiresDoc, AdvancesDoc, OfferMode, StartMode, Priority, ArtifactUri, ContentHash, Executor, ExecutorRev, ParamsDoc, Ownership, SchemaVersion, PublishedAt, PublishedBy, IsDisabled, Compensable, CompensationRef, CompensationOps.

Executor is an asset reference (`Executor` + `ExecutorRev`; DDL columns `executor` / `executor_rev`), not an installer-type enum. A revision is immutable; changing bytes requires a new revision or a `replaces` edge (P4).

`Compensable`/`CompensationRef`/`CompensationOps` declare the optional recovery step for the entry. The plan step carries the declaration to the Agent, and the recovery runs as a normal executor invocation — it never introduces a new job state.

### Release

ReleaseId PK. Label, PolicyDoc, RequirementSchemaVersion, OpenedAt, ClosedAt, CreatedBy.

### Host

HostId PK. DisplayName, LastSeenAt, StateDoc, optional legacy progressive fields.

### HostKey

KeyId PK. HostId FK, SecretHash (SHA-256 hex; plaintext `rmk_…` token returned once), Label, CreatedAt, CreatedBy, RetireAfter, RevokedAt, LastUsedAt. A host key authenticates one machine identity bound to `HostId`.

### Requirement

RequirementId PK. PredicateDoc, SchemaVersion.

## Edge tables

Use explicit from/to keys (portable adjacency):

| Table | From | To | Attributes |
|-------|------|----|------------|
| Requires | CatalogEntry (EntryId, Rev) | CatalogEntry or capability id | optional |
| Replaces | CatalogEntry (EntryId, Rev) | CatalogEntry (EntryId, Rev=0 wildcard) | supersession |
| ReleaseRequires | ReleaseId | EntryId/Rev **or** RequirementId | kind discriminator |

## Volume tables

### HostJournal

`(HostId, EntryId, Rev)` unique latest row (+ `AppliedAt`). Columns: ContentHash, Status, AppliedAt, Source (`agent` \| `legacy-bridge`).

### HostPlanConfirm

`HostId` PK. Columns: PlanDigest, SupplyLockDigest (nullable), ConfirmedAt, ConfirmedBy. Stores the strict P14 plan-level operator confirmation bound to the canonical `sha256` digest of the ordered `entryId@rev` steps and, when a supply lock applies, its effective digest. Rows written before the supply digest existed keep a NULL value and remain valid.

### HostHealth

`HostId` PK. Columns: ReportedAt, LastDueAt, Version, LastTickAt, TickLagSeconds, QueueDepth, Lease (`held`|`free`|`unknown`), CurrentStep, LastError, ProbeHealth, DiskFreeBytes, SQLiteOk, ClockSkewSeconds, Capabilities.

Latest-only heartbeat, separate from `ObservedState`. `ReportedAt IS NULL` means the row was created by the `/due` activity touch before any heartbeat arrived, so a host that only polls is never reported as live. `LastError`, `ProbeHealth`, and `Capabilities` are capped and redacted by the Agent before sending.

### HostCollectionState

`HostId` PK. Columns: Digest, State (`collecting`|`ready`), ReleaseId, Requirements, UpdatedAt.

Durable per-host collection projection used only to detect a collection-digest change on the `/due` path and write one audit event per transition. The digest is informational and does not gate execution (P14 is unchanged). `Requirements` is the capped summary emitted in the audit payload, not the full projection. A host that has always been ready has no row. The table is optional at runtime: if it is missing (rollback or disaster recovery), the Engine degrades to "no transition detection" and `/due` keeps serving.

### ParameterObservation

`(HostId, EndpointId, ParameterId)` PK. Columns: SchemaVersion, ValueJson, Status (`ok`|`error`|`unknown`), ObservedAt, ReportedAt, ProviderRef, ProviderVersion, ProviderContentHash, SigningKeyId, EvidenceRef, ErrorCode, ErrorDetail.

Latest per-parameter observation with provenance. `stale`/`missing` are computed from `ObservedAt` plus the catalog freshness, never stored as a reported status.

### ParameterObservationHistory

`ObservationId` PK (bigserial). Append-only copy of each accepted observation for diagnosis. Retention is an operator policy; the latest row in `ParameterObservation` is authoritative.

### ReleaseSupplyLock

`ReleaseId` PK. Columns: PolicyVersion, LockJson, LockDigest, ResolvedAt. The release base of the effective supply chain lock; persisted once and reused, so a provider admission or upgrade never silently changes an existing release.

### HostSupplyLock

`HostId` PK. Columns: LockDigest, UpdatedAt. The last effective lock digest served to the host; observation reports echo it and a mismatch fails closed.

### InstallJob

JobId, HostId, EntryId, Rev, State, PlanDigest, LastExitCode, ErrorMessage, RebootPending, ConfirmedAt, ConfirmedBy, TransitionId, UpdatedAt, plus the step-progress and compensation columns: ProgressStepIndex (1-based; 0 = not started), ProgressStepTotal, ProgressLabel, ProgressPct, LastProgressAt, CompensationStatus, CompensationEvidenceUri, CompensationAt.

Progress is step-level in v1; there is no intra-step executor ABI. `LastProgressAt` drives the progress-stuck view. Enforces P6 via a partial unique index on `(HostId) WHERE State = 'installing'`.

### OpsJob

OpsId, HostId, State, EvidenceUri, RequestedBy, SelfUpdatePhase (`staged`|`applying`|`healthy`|`rolled-back`|`failed`). Payload is exclusive (check constraint):

- Preferred: Executor, ExecutorRev, ParamsDoc (executorRef apply).
- Escape hatch: ArchiveUri, ArchiveHash, Entrypoint (archive + entrypoint launcher).

### ExecutorAsset

`(ExecutorId, Rev)` PK (immutable once published — P4). Columns: ContentHash, Format (`manifest` default), ParamsSchema, PublishedAt. Registry for executor assets (`exec.*` core engines and `ext.*` pack engines); bytes live in the blob store keyed by ContentHash.

### ExtensionManifest

`(PackId, Rev)` PK, FK to `ExecutorAsset`. Columns: ManifestHash, ManifestJson, ProvidesJson, SignatureJson (nullable), SigningKeyId (nullable), SignedHash (nullable), ValidatedAt. Validated `relando.ext/v1` pack index at the pinned rev; the optional Ed25519 signature covers the canonical pack id/rev/content hash.

### ExtensionPin

PackId PK. Columns: PinnedRev, Enabled, UpdatedBy, UpdatedAt. Control-plane Extension Gallery pin index: which `ext.*` packs the fleet may fetch. Pack content itself stays in `ExecutorAsset`; disabling a pin never deletes the asset.

### ParameterCatalogRevision

RevisionId PK (bigserial). Columns: Digest (unique), SchemaVersion, DocumentJson, SignatureJson, SigningKeyId, Source (`migration`|`admission`|`floor`), MigrationVersion, CreatedAt, CreatedBy, IsActive.

An immutable, content-addressed vocabulary document. `DocumentJson` stores the canonical bytes as text, never `jsonb`, because a re-serialized document would no longer hash to the stored digest; the Engine verifies the bytes against the digest on every read. At most one row is active (partial unique index). The Engine seeds the embedded floor at startup and only activates it when no active row exists, so a restart never overrides an operator's revision.

### ParameterAdmission

`(ParameterId, SchemaVersion)` PK. Columns: State, ContractJson, ContractDigest, ProposedDigest, Owner, Proposer, ProposerKind, PackId, PackRev, Justification, DecisionBy, DecidedAt, ReplacedBy, ImpactJson, CreatedAt, UpdatedAt.

One row per parameter contract. The contract is immutable for that key: a semantic change needs a new `SchemaVersion`, so `ContractDigest` is the comparison token. The state set (`proposed → in_review → admitted → deprecated → retired`, plus `rejected`/`withdrawn`) is owned by the Engine's admission package, not duplicated as a SQL check constraint.

### ProviderAdmission

`(ParameterId, SchemaVersion, PackId, Rev)` PK. Columns: State (`proposed → admitted → revoked`), ContractDigest, Capabilities, RiskClass, ProposedBy, DecisionBy, DecidedAt, RevokedBy, RevokedAt, RevokeReason, AmendedAt, AmendedReason, CreatedAt, UpdatedAt.

One row per provider edge. Admission of an edge is separate from the pack pin and from the pack signature: these rows hold no key material, no signature, and no secret.

### AuditEvent

EventId, At, Actor, Action, Subject, PayloadDoc. Append-only; the actor is always server-derived from the authenticated identity.

### ArtifactBlobMeta

ContentHash PK, Size, StorageUri, Kind (`delivery` | `executor` | `extension_pack` | `other` — advisory blob typing, not an apply enum; matches the OpenAPI vocabulary).

### PortalSession

SessionHash PK (SHA-256 of the HttpOnly cookie value), Subject, RolesDoc, CsrfHash, AuthMode (`lab-key` | `oidc`), Issuer, CreatedAt, ExpiresAt, LastSeenAt, RevokedAt. Server-side Portal session for the HttpOnly cookie and CSRF double-submit.

## Indexes (logical)

- HostJournal by HostId + AppliedAt, unique on (HostId, EntryId, Rev)
- ParameterObservation by HostId + ParameterId
- ParameterObservationHistory by HostId + ParameterId + ObservedAt DESC
- InstallJob by HostId + State, partial unique on HostId where `state = 'installing'`
- OpsJob by HostId + State
- HostKey by HostId; active keys filtered by `revoked_at IS NULL` and `retire_after`
- HostHealth by ReportedAt DESC
- ParameterCatalogRevision unique on `is_active` where `is_active`; by CreatedAt DESC
- ParameterAdmission by State, Owner, PackId
- ProviderAdmission by State, PackId
- AuditEvent by Subject + At DESC
- PortalSession by ExpiresAt (cleanup)
- Fleet projections over Host + HostJournal + InstallJob + HostPlanConfirm + HostHealth + open Release
