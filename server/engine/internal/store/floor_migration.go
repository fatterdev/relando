package store

// SR4: embedded floor v2 activation (the planned full-floor wave).
//
// The v1 floor is frozen in pkg/paramcatalog/catalog_v1.json (LoadV1Floor /
// V1FloorVersion). On startup the Engine seeds the embedded v2 floor as a
// revision candidate (SeedEmbeddedCatalogRevision) and then calls
// MigrateEmbeddedCatalogFloor:
//
//   - active revision is the previous embedded v1 floor: one transaction writes
//     the v1 twins as deprecated and the v2 contracts as admitted, rebuilds the
//     canonical v2 document from the admission rows, inserts/activates the v2
//     revision and audits vocabulary.floor.migrate. The v1 revision row is left
//     in place, so a rollback reactivates it.
//   - active revision is the embedded v2 floor: already current. If the
//     admission table is incomplete (a fresh database, or a table left with
//     v1-only rows by an operator activation) the same transition writes the
//     missing rows and audits; a complete table is a no-op.
//   - active revision is an operator revision: untouched. The v2 floor stays a
//     candidate; ActivateEmbeddedCatalogFloor performs the admission
//     transitions and builds the revision when an operator explicitly asks.
//
// The migration is idempotent and runs in one transaction: a failure leaves the
// active revision, the admission rows and the audit unchanged.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/jackc/pgx/v5"
)

// FloorMigrationVersion is the migration marker recorded on the revision and
// the audit payload of the SR4 floor wave. It is a data/control-plane
// migration, not a schema migration.
const FloorMigrationVersion = "sr4_floor_v2"

// FloorMigrationResult reports what MigrateEmbeddedCatalogFloor /
// ActivateEmbeddedCatalogFloor did.
type FloorMigrationResult struct {
	// ActiveDigest is the active revision before the call (empty when none).
	ActiveDigest string
	// FloorDigest is the embedded v2 floor digest.
	FloorDigest string
	// ResultDigest is the active revision after the call (empty when none).
	ResultDigest string
	// Migrated reports that the admission rows were transitioned and/or the
	// v2 revision was activated.
	Migrated bool
	// AlreadyCurrent reports that the embedded v2 floor was already active.
	AlreadyCurrent bool
	// Candidate reports that an operator revision is active and the v2 floor
	// was offered as a candidate migration (no writes).
	Candidate bool
}

// MigrateEmbeddedCatalogFloor is the startup seam. It migrates only when the
// active revision is the previous embedded v1 floor; an operator revision is
// left untouched and reported as a candidate. A failure is returned to the
// caller (startup logs it and continues) and no partial migration is written.
func (db *DB) MigrateEmbeddedCatalogFloor(ctx context.Context) (FloorMigrationResult, error) {
	return db.migrateEmbeddedFloor(ctx, false)
}

// ActivateEmbeddedCatalogFloor performs the explicit operator activation: the
// admission transitions are written and a v2 revision is rebuilt from every
// admission row and activated. It is the action behind an operator's "migrate
// the embedded floor" decision when an operator revision was active at startup.
func (db *DB) ActivateEmbeddedCatalogFloor(ctx context.Context) (FloorMigrationResult, error) {
	return db.migrateEmbeddedFloor(ctx, true)
}

func (db *DB) migrateEmbeddedFloor(ctx context.Context, explicit bool) (FloorMigrationResult, error) {
	var result FloorMigrationResult
	floor, err := paramcatalog.Load()
	if err != nil {
		return result, fmt.Errorf("floor migration: %w", err)
	}
	floorDigest, err := paramcatalog.Digest(floor)
	if err != nil {
		return result, fmt.Errorf("floor migration: %w", err)
	}
	v1Digest := paramcatalog.V1FloorVersion()
	if v1Digest == "" {
		return result, fmt.Errorf("floor migration: the v1 floor digest is empty (fail-closed)")
	}
	if v1Digest == floorDigest {
		return result, fmt.Errorf("floor migration: the v1 and v2 floor digests are identical (fail-closed)")
	}
	result.FloorDigest = floorDigest

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAdmissionTx(ctx, tx); err != nil {
		return result, err
	}
	if err := lockCatalogRevisionTx(ctx, tx); err != nil {
		return result, err
	}

	active, found, err := activeCatalogRevisionTx(ctx, tx)
	if err != nil {
		return result, err
	}
	if found {
		result.ActiveDigest = active.Digest
		result.ResultDigest = active.Digest
	}

	switch {
	case !found:
		if !explicit {
			// The startup seeder activates the floor on a fresh database; the
			// backfill then seeds the admission rows. Nothing to migrate.
			if err := tx.Commit(ctx); err != nil {
				return result, err
			}
			return result, nil
		}
	case active.Digest == floorDigest:
		result.AlreadyCurrent = true
		if !explicit {
			// The v2 floor is active; a fresh database has no admission rows
			// yet. Reconcile them here (the startup backfill would otherwise
			// no-op on a table left with v1-only rows by an operator
			// activation), and skip the writes when the floor is complete.
			complete, err := admissionFloorCompleteTx(ctx, tx, floor)
			if err != nil {
				return result, err
			}
			if complete {
				if err := tx.Commit(ctx); err != nil {
					return result, err
				}
				return result, nil
			}
		}
	case active.Digest != v1Digest:
		if !explicit {
			// An operator revision is the control plane's source of truth. The
			// v2 floor was seeded as a candidate; an explicit activation is the
			// operator's decision.
			result.Candidate = true
			if err := tx.Commit(ctx); err != nil {
				return result, err
			}
			return result, nil
		}
	}

	// Write the floor lifecycle to the admission rows. The v1 twins become
	// deprecated (replacedBy 2); the v2 contracts become admitted. The owner is
	// never reassigned by the migration.
	for _, p := range floor.Parameters {
		state, ok := floorAdmissionState(p)
		if !ok {
			return result, fmt.Errorf("floor migration %s@%d: lifecycle %q is not migratable (fail-closed)",
				p.ID, p.SchemaVersion, p.Lifecycle)
		}
		if err := upsertFloorAdmissionTx(ctx, tx, p, state); err != nil {
			return result, err
		}
	}

	contracts, err := loadAdmissionContracts(ctx, tx)
	if err != nil {
		return result, fmt.Errorf("floor migration: %w", err)
	}
	doc, rebuilt, digest, err := admission.BuildDocument(floor, contracts)
	if err != nil {
		return result, fmt.Errorf("floor migration: %w", err)
	}
	// When the active revision is the v1 floor or the v2 floor, the admission
	// rows must reproduce the embedded v2 floor exactly. A mismatch means an
	// extra admitted row contradicts the active revision; fail closed instead
	// of serving a mixed document.
	if found && (active.Digest == v1Digest || active.Digest == floorDigest) && digest != floorDigest {
		return result, fmt.Errorf("floor migration: rebuilt document %s does not match the embedded floor %s (fail-closed)",
			digest, floorDigest)
	}
	if !found {
		// A direct explicit activation without a seeded revision: the rebuilt
		// document is the floor (there are no operator rows on a fresh table).
		if digest != floorDigest {
			return result, fmt.Errorf("floor migration: rebuilt document %s does not match the embedded floor %s (fail-closed)",
				digest, floorDigest)
		}
	}

	revisionChanged := !found || active.Digest != digest
	result.Migrated = true
	if revisionChanged {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_catalog_revision
				(digest, schema_version, document_json, source, migration_version, created_by)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (digest) DO NOTHING`,
			digest, doc.SchemaVersion, string(rebuilt), CatalogRevisionSourceMigration,
			FloorMigrationVersion, AdmissionSystemActor); err != nil {
			return result, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE rm.parameter_catalog_revision SET is_active=false
			WHERE is_active AND digest <> $1`, digest); err != nil {
			return result, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE rm.parameter_catalog_revision SET is_active=true
			WHERE digest = $1`, digest); err != nil {
			return result, err
		}
		result.ResultDigest = digest
	}

	payload := map[string]any{
		"from":            result.ActiveDigest,
		"to":              result.ResultDigest,
		"floor":           floorDigest,
		"v1Floor":         v1Digest,
		"contracts":       len(contracts),
		"migration":       FloorMigrationVersion,
		"explicit":        explicit,
		"revisionChanged": revisionChanged,
	}
	if err := AuditTx(ctx, tx, AdmissionSystemActor, "vocabulary.floor.migrate", digest, payload); err != nil {
		return result, err
	}

	if err := tx.Commit(ctx); err != nil {
		return result, err
	}
	return result, nil
}

// admissionFloorCompleteTx reports whether every embedded floor contract has an
// admission row in the state its lifecycle requires. It is the idempotence check
// for an already-active v2 floor: a complete table is a no-op, an incomplete or
// drifted one is reconciled by the migration.
func admissionFloorCompleteTx(ctx context.Context, q admissionQuerier, floor *paramcatalog.Catalog) (bool, error) {
	for _, p := range floor.Parameters {
		state, ok := floorAdmissionState(p)
		if !ok {
			return false, fmt.Errorf("floor migration: %s@%d lifecycle %q is not migratable (fail-closed)",
				p.ID, p.SchemaVersion, p.Lifecycle)
		}
		var present bool
		if err := q.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM rm.parameter_admission
				WHERE parameter_id = $1 AND schema_version = $2 AND state = $3
			)`, p.ID, p.SchemaVersion, state).Scan(&present); err != nil {
			return false, fmt.Errorf("floor migration: read admission coverage for %s@%d: %w", p.ID, p.SchemaVersion, err)
		}
		if !present {
			return false, nil
		}
	}
	return true, nil
}

// floorAdmissionState maps a floor contract lifecycle to the admission state the
// backfill and the migration write. A retired or unknown lifecycle is not
// seedable (fail-closed): the document builder drops a retired contract, so
// writing an admission row for it would contradict the served revision.
func floorAdmissionState(p paramcatalog.Parameter) (string, bool) {
	switch p.Lifecycle {
	case paramcatalog.LifecycleActive:
		return admission.ParameterAdmitted, true
	case paramcatalog.LifecycleDeprecated:
		return admission.ParameterDeprecated, true
	default:
		return "", false
	}
}

// upsertFloorAdmissionTx writes one floor admission row. A state change updates
// the decision provenance; an unchanged state keeps the operator's decision
// fields and only refreshes the stored contract. The owner column is never
// reassigned by the floor migration.
func upsertFloorAdmissionTx(ctx context.Context, tx pgx.Tx, p paramcatalog.Parameter, state string) error {
	contractJSON, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("floor migration %s@%d: contract: %w", p.ID, p.SchemaVersion, err)
	}
	ct, err := tx.Exec(ctx, `
		INSERT INTO rm.parameter_admission (
			parameter_id, schema_version, state, contract_json, contract_digest,
			proposed_digest, owner, proposer, proposer_kind, decision_by, decided_at, replaced_by
		) VALUES ($1,$2,$3,$4,$5,$5,$6,$7,'migration',$7,now(),$8)
		ON CONFLICT (parameter_id, schema_version) DO UPDATE SET
			state = EXCLUDED.state,
			contract_json = EXCLUDED.contract_json,
			contract_digest = EXCLUDED.contract_digest,
			replaced_by = EXCLUDED.replaced_by,
			decision_by = CASE WHEN rm.parameter_admission.state = EXCLUDED.state
				THEN rm.parameter_admission.decision_by ELSE EXCLUDED.decision_by END,
			decided_at = CASE WHEN rm.parameter_admission.state = EXCLUDED.state
				THEN rm.parameter_admission.decided_at ELSE EXCLUDED.decided_at END,
			updated_at = now()`,
		p.ID, p.SchemaVersion, state, contractJSON, paramcatalog.ContractDigest(p),
		p.Owner, AdmissionSystemActor, nullableInt(p.ReplacedBy))
	if err != nil {
		return fmt.Errorf("floor migration %s@%d: %w", p.ID, p.SchemaVersion, err)
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("floor migration %s@%d: no admission row written (fail-closed)", p.ID, p.SchemaVersion)
	}
	return nil
}
