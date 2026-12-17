package store

// SR4 floor migration integration coverage. Each test runs in its own scratch
// database (TEST_DATABASE_URL is the admin DSN) and skips without it.

import (
	"context"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
)

// seedV1FloorActive seeds the frozen v1 floor (catalog_v1.json) as a revision
// and activates it, so a test can start from the pre-SR4 control plane.
func seedV1FloorActive(t *testing.T, db *DB, ctx context.Context) string {
	t.Helper()
	v1, err := paramcatalog.LoadV1Floor()
	if err != nil {
		t.Fatalf("load the v1 floor: %v", err)
	}
	doc, err := paramcatalog.Canonical(v1)
	if err != nil {
		t.Fatalf("canonical v1 floor: %v", err)
	}
	digest, err := paramcatalog.Digest(v1)
	if err != nil {
		t.Fatalf("digest v1 floor: %v", err)
	}
	if digest != paramcatalog.V1FloorVersion() {
		t.Fatalf("v1 floor digest = %q, want %q", digest, paramcatalog.V1FloorVersion())
	}
	if _, _, err := db.SeedCatalogRevision(ctx, CatalogRevision{
		Digest:        digest,
		SchemaVersion: paramcatalog.SchemaVersionV1,
		DocumentJSON:  doc,
		Source:        CatalogRevisionSourceImport,
		CreatedBy:     "integration-test",
	}); err != nil {
		t.Fatalf("seed v1 floor revision: %v", err)
	}
	if err := db.ActivateCatalogRevision(ctx, digest); err != nil {
		t.Fatalf("activate v1 floor revision: %v", err)
	}
	return digest
}

func floorAdmissionStates(t *testing.T, db *DB, ctx context.Context) (admitted, deprecated int) {
	t.Helper()
	rows, err := db.ListParameterAdmissions(ctx, AdmissionFilter{})
	if err != nil {
		t.Fatalf("list parameter admissions: %v", err)
	}
	for _, row := range rows {
		switch row.State {
		case admission.ParameterAdmitted:
			admitted++
		case admission.ParameterDeprecated:
			deprecated++
		}
	}
	return admitted, deprecated
}

// TestFloorSeedLifecycle is SR4.6: the startup seeder maps the v2 floor's
// lifecycle to admission state (active -> admitted, deprecated -> deprecated)
// and does not re-admit the v1 twins.
func TestFloorSeedLifecycle(t *testing.T) {
	db, ctx := scratchDB(t, "floor_seed_lifecycle")
	floor := seedFloorActive(t, db, ctx)
	if floor != paramcatalog.EmbeddedVersion() {
		t.Fatalf("active floor = %q, want %q", floor, paramcatalog.EmbeddedVersion())
	}
	if inserted, err := db.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("backfill: %v", err)
	} else if inserted != 14 {
		t.Fatalf("backfill inserted %d rows, want 14", inserted)
	}
	admitted, deprecated := floorAdmissionStates(t, db, ctx)
	if admitted != 7 || deprecated != 7 {
		t.Fatalf("admission states = %d admitted / %d deprecated, want 7/7", admitted, deprecated)
	}
	floorCatalog := embeddedFloorCatalog(t)
	for _, id := range []string{
		"app.config.counter", "app.registry.build", "app.version.line", "db.engine.version",
		"os.build", "os.hostname", "sql.shared",
	} {
		v1, found, err := db.GetParameterAdmission(ctx, id, 1)
		if err != nil || !found {
			t.Fatalf("%s@1: found=%t err=%v", id, found, err)
		}
		if v1.State != admission.ParameterDeprecated || v1.ReplacedBy != 2 {
			t.Fatalf("%s@1 = %q/replacedBy %d, want deprecated/2", id, v1.State, v1.ReplacedBy)
		}
		v2, found, err := db.GetParameterAdmission(ctx, id, 2)
		if err != nil || !found {
			t.Fatalf("%s@2: found=%t err=%v", id, found, err)
		}
		if v2.State != admission.ParameterAdmitted || v2.ReplacedBy != 0 {
			t.Fatalf("%s@2 = %q/replacedBy %d, want admitted/0", id, v2.State, v2.ReplacedBy)
		}
		active, ok := floorCatalog.Lookup(id)
		if !ok || active.SchemaVersion != 2 {
			t.Fatalf("active %s = %+v/%t, want v2", id, active, ok)
		}
	}
	// A re-run is a no-op.
	if again, err := db.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("re-run the backfill: %v", err)
	} else if again != 0 {
		t.Fatalf("re-run inserted %d rows, want 0", again)
	}
}

// TestFloorV2Activation is SR4.7: the v1-floor-active startup migrates to v2 in
// one audited transaction, an operator revision is left untouched and offered
// as a candidate, explicit activation performs the transitions, and the v1
// revision remains available for rollback.
func TestFloorV2Activation(t *testing.T) {
	db, ctx := scratchDB(t, "floor_v2_activation")
	v1Digest := seedV1FloorActive(t, db, ctx)
	floorDigest := paramcatalog.EmbeddedVersion()

	// Pre-SR4 state: the v1 floor active with seven admitted v1 rows.
	if inserted, err := db.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("backfill the v1 floor: %v", err)
	} else if inserted != 7 {
		t.Fatalf("v1 backfill inserted %d rows, want 7", inserted)
	}
	admitted, deprecated := floorAdmissionStates(t, db, ctx)
	if admitted != 7 || deprecated != 0 {
		t.Fatalf("v1 admission states = %d admitted / %d deprecated, want 7/0", admitted, deprecated)
	}

	result, err := db.MigrateEmbeddedCatalogFloor(ctx)
	if err != nil {
		t.Fatalf("migrate the floor: %v", err)
	}
	if !result.Migrated || result.ActiveDigest != v1Digest || result.ResultDigest != floorDigest {
		t.Fatalf("migration result = %+v, want v1 -> v2", result)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active revision: found=%t err=%v", found, err)
	}
	if active.Digest != floorDigest || active.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("active revision = %q/schema %d, want the v2 floor", active.Digest, active.SchemaVersion)
	}
	admitted, deprecated = floorAdmissionStates(t, db, ctx)
	if admitted != 7 || deprecated != 7 {
		t.Fatalf("migrated admission states = %d admitted / %d deprecated, want 7/7", admitted, deprecated)
	}
	// The v1 revision is the rollback source: still present, no longer active.
	v1Rev, found, err := db.GetCatalogRevision(ctx, v1Digest)
	if err != nil || !found {
		t.Fatalf("v1 revision: found=%t err=%v", found, err)
	}
	if v1Rev.IsActive {
		t.Fatal("the v1 revision is still active after the migration")
	}
	if err := validateCatalogRevision(v1Rev); err != nil {
		t.Fatalf("the v1 rollback revision is corrupt: %v", err)
	}

	// Exactly one migration audit row, written by the system actor.
	var audits int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='vocabulary.floor.migrate' AND actor=$1`, AdmissionSystemActor).Scan(&audits); err != nil {
		t.Fatalf("read the migration audit: %v", err)
	}
	if audits != 1 {
		t.Fatalf("migration audits = %d, want 1", audits)
	}

	// A restart is a no-op: already current, no second audit.
	again, err := db.MigrateEmbeddedCatalogFloor(ctx)
	if err != nil {
		t.Fatalf("re-run the migration: %v", err)
	}
	if !again.AlreadyCurrent || again.Migrated {
		t.Fatalf("re-run result = %+v, want alreadyCurrent", again)
	}
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='vocabulary.floor.migrate' AND actor=$1`, AdmissionSystemActor).Scan(&audits); err != nil {
		t.Fatalf("read the migration audit: %v", err)
	}
	if audits != 1 {
		t.Fatalf("re-run wrote a second migration audit: %d", audits)
	}

	// A drifted admission state (a v2 row marked deprecated) is reconciled by
	// the next startup: the migration rewrites the floor lifecycle and audits,
	// but the active revision does not move.
	if _, err := db.Pool.Exec(ctx, `
		UPDATE rm.parameter_admission SET state=$1
		WHERE parameter_id='db.engine.version' AND schema_version=2`,
		admission.ParameterDeprecated); err != nil {
		t.Fatalf("drift the admission state: %v", err)
	}
	repaired, err := db.MigrateEmbeddedCatalogFloor(ctx)
	if err != nil {
		t.Fatalf("reconcile the admission state: %v", err)
	}
	if !repaired.AlreadyCurrent || !repaired.Migrated || repaired.ResultDigest != floorDigest {
		t.Fatalf("reconcile result = %+v, want alreadyCurrent/migrated without a revision move", repaired)
	}
	row, found, err := db.GetParameterAdmission(ctx, "db.engine.version", 2)
	if err != nil || !found || row.State != admission.ParameterAdmitted {
		t.Fatalf("reconciled admission = %+v found=%t err=%v, want admitted", row, found, err)
	}
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='vocabulary.floor.migrate' AND actor=$1`, AdmissionSystemActor).Scan(&audits); err != nil {
		t.Fatalf("read the reconciliation audit: %v", err)
	}
	if audits != 2 {
		t.Fatalf("reconciliation audits = %d, want 2", audits)
	}

	// An operator revision is the control plane's source of truth: the startup
	// migration leaves it active and offers the v2 floor as a candidate.
	operatorDoc, operatorDigest, _ := customCatalogDocument(t)
	if _, _, err := db.SeedCatalogRevision(ctx, CatalogRevision{
		Digest:        operatorDigest,
		SchemaVersion: paramcatalog.SchemaVersionV2,
		DocumentJSON:  operatorDoc,
		Source:        CatalogRevisionSourceImport,
		CreatedBy:     "integration-test",
	}); err != nil {
		t.Fatalf("seed the operator revision: %v", err)
	}
	if err := db.ActivateCatalogRevision(ctx, operatorDigest); err != nil {
		t.Fatalf("activate the operator revision: %v", err)
	}
	candidate, err := db.MigrateEmbeddedCatalogFloor(ctx)
	if err != nil {
		t.Fatalf("migrate with an operator revision: %v", err)
	}
	if !candidate.Candidate || candidate.Migrated || candidate.ActiveDigest != operatorDigest {
		t.Fatalf("operator migration result = %+v, want candidate/no writes", candidate)
	}
	active, found, err = db.ActiveCatalogRevision(ctx)
	if err != nil || !found || active.Digest != operatorDigest {
		t.Fatalf("operator revision moved: found=%t err=%v active=%q", found, err, active.Digest)
	}

	// Explicit activation performs the admission transitions and rebuilds the
	// revision from the admission rows.
	explicit, err := db.ActivateEmbeddedCatalogFloor(ctx)
	if err != nil {
		t.Fatalf("explicit floor activation: %v", err)
	}
	if !explicit.Migrated || explicit.ResultDigest != floorDigest {
		t.Fatalf("explicit activation = %+v, want the v2 floor", explicit)
	}
	active, found, err = db.ActiveCatalogRevision(ctx)
	if err != nil || !found || active.Digest != floorDigest {
		t.Fatalf("explicit activation active = %q found=%t err=%v, want the v2 floor", active.Digest, found, err)
	}
	operatorRev, found, err := db.GetCatalogRevision(ctx, operatorDigest)
	if err != nil || !found {
		t.Fatalf("operator revision: found=%t err=%v", found, err)
	}
	if operatorRev.IsActive {
		t.Fatal("the operator revision is still active after the explicit activation")
	}

	// Rollback reactivates the v1 revision and serves the v1 document.
	if err := db.ActivateCatalogRevision(ctx, v1Digest); err != nil {
		t.Fatalf("rollback to the v1 floor: %v", err)
	}
	rollback, err := db.activeCatalog(ctx)
	if err != nil {
		t.Fatalf("read the rollback catalog: %v", err)
	}
	if rollback.SchemaVersion != paramcatalog.SchemaVersionV1 {
		t.Fatalf("rollback catalog schemaVersion = %d, want 1", rollback.SchemaVersion)
	}
	if _, ok := rollback.LookupVersion("db.engine.version", 2); ok {
		t.Fatal("the v1 rollback document serves the v2 contract")
	}
}
