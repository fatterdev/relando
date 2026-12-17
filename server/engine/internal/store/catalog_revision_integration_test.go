package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/google/uuid"
)

// customCatalogDocument returns a canonical document that differs from the
// embedded floor by exactly one test-only parameter. The id is unique per call,
// so concurrent runs never share a digest and cleanup is exact.
func customCatalogDocument(t *testing.T) (doc []byte, digest, parameterID string) {
	t.Helper()
	floor, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	floorDoc, err := paramcatalog.Canonical(floor)
	if err != nil {
		t.Fatalf("canonical embedded catalog: %v", err)
	}
	// Parse a private copy: Load returns a shared read-only catalog.
	catalog, err := paramcatalog.Parse(floorDoc)
	if err != nil {
		t.Fatalf("parse embedded catalog copy: %v", err)
	}
	parameterID = "test.revision." + strings.ReplaceAll(uuid.NewString(), "-", "")
	catalog.Parameters = append(catalog.Parameters, paramcatalog.Parameter{
		ID:             parameterID,
		DisplayName:    "Test-only catalog revision parameter",
		Description:    "Integration test data; never part of the embedded floor.",
		SchemaVersion:  1,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindManual,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityManual,
	})
	doc, err = paramcatalog.Canonical(catalog)
	if err != nil {
		t.Fatalf("canonical custom catalog: %v", err)
	}
	digest, err = paramcatalog.Digest(catalog)
	if err != nil {
		t.Fatalf("digest custom catalog: %v", err)
	}
	return doc, digest, parameterID
}

// seedFloorActive seeds the embedded floor and makes it the active revision, so
// a test starts from a known revision. A scratch database starts empty; on a
// database left on another revision this restores the floor.
func seedFloorActive(t *testing.T, db *DB, ctx context.Context) string {
	t.Helper()
	floor := paramcatalog.EmbeddedVersion()
	if floor == "" {
		t.Fatal("embedded catalog digest is empty")
	}
	if _, _, err := db.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed embedded catalog revision: %v", err)
	}
	if err := db.ActivateCatalogRevision(ctx, floor); err != nil {
		t.Fatalf("activate embedded catalog revision: %v", err)
	}
	return floor
}

func TestSeedRevisionMatchesFloor(t *testing.T) {
	db, ctx := scratchDB(t, "seed_revision_matches_floor")
	floor := paramcatalog.EmbeddedVersion()
	if floor == "" {
		t.Fatal("embedded catalog digest is empty")
	}

	if _, _, err := db.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed embedded catalog revision: %v", err)
	}
	// Known starting point: on a fresh scratch database the seed above already
	// activated the floor; this restores it if the database was left on another
	// revision. Activation is idempotent when the floor is already active.
	if err := db.ActivateCatalogRevision(ctx, floor); err != nil {
		t.Fatalf("activate embedded catalog revision: %v", err)
	}

	rev, found, err := db.GetCatalogRevision(ctx, floor)
	if err != nil {
		t.Fatalf("get seeded revision: %v", err)
	}
	if !found {
		t.Fatal("the seeded floor revision is missing")
	}
	if !rev.IsActive {
		t.Fatal("the seeded floor revision must be active")
	}
	if rev.Digest != floor {
		t.Fatalf("digest=%q want %q", rev.Digest, floor)
	}
	if rev.Source != CatalogRevisionSourceMigration {
		t.Fatalf("source=%q want %q", rev.Source, CatalogRevisionSourceMigration)
	}
	if rev.CreatedBy != CatalogRevisionSystemActor {
		t.Fatalf("createdBy=%q want %q", rev.CreatedBy, CatalogRevisionSystemActor)
	}
	if rev.MigrationVersion != CatalogRevisionMigrationVersion {
		t.Fatalf("migrationVersion=%q want %q", rev.MigrationVersion, CatalogRevisionMigrationVersion)
	}
	if rev.SchemaVersion != paramcatalog.SchemaVersion {
		t.Fatalf("schemaVersion=%d want %d", rev.SchemaVersion, paramcatalog.SchemaVersion)
	}
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil {
		t.Fatalf("canonical embedded catalog: %v", err)
	}
	if !bytes.Equal(rev.DocumentJSON, canonical) {
		t.Fatal("the seeded document is not the embedded catalog's canonical form")
	}
	if got := paramcatalog.CanonicalDigest(catalog); got != floor {
		t.Fatalf("EmbeddedVersion=%q but CanonicalDigest(embedded)=%q", floor, got)
	}

	var rows, activeRows int
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.parameter_catalog_revision WHERE digest=$1`, floor).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rows for the floor digest=%d want 1", rows)
	}
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.parameter_catalog_revision WHERE is_active`).Scan(&activeRows); err != nil {
		t.Fatal(err)
	}
	if activeRows != 1 {
		t.Fatalf("active revisions=%d want exactly 1", activeRows)
	}

	// Re-running the seeder is a no-op.
	seeded, activated, err := db.SeedEmbeddedCatalogRevision(ctx)
	if err != nil {
		t.Fatalf("re-run seeder: %v", err)
	}
	if seeded || activated {
		t.Fatalf("re-running the seeder must be a no-op (seeded=%t activated=%t)", seeded, activated)
	}

	// With the row present but no active revision (for example after a
	// rollback that cleared the pointer) the seeder reactivates the floor and
	// does not insert a second row.
	if _, err := db.Pool.Exec(ctx,
		`UPDATE rm.parameter_catalog_revision SET is_active=false WHERE is_active`); err != nil {
		t.Fatal(err)
	}
	seeded, activated, err = db.SeedEmbeddedCatalogRevision(ctx)
	if err != nil {
		t.Fatalf("seed with no active revision: %v", err)
	}
	if seeded {
		t.Fatal("the floor row already exists; the seeder must not insert it twice")
	}
	if !activated {
		t.Fatal("with no active revision the seeder must activate the floor")
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil {
		t.Fatalf("read the reactivated revision: %v", err)
	}
	if !found || active.Digest != floor {
		t.Fatalf("active revision=%q found=%t want the floor %q", active.Digest, found, floor)
	}

	// Two concurrent seeders of one fresh revision produce one row and do not
	// disturb the active revision.
	doc, digest, _ := customCatalogDocument(t)
	fresh := CatalogRevision{
		Digest:        digest,
		SchemaVersion: paramcatalog.SchemaVersion,
		DocumentJSON:  doc,
		Source:        CatalogRevisionSourceImport,
		CreatedBy:     "integration-test",
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	results := make(chan [2]bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seeded, activated, err := db.SeedCatalogRevision(ctx, fresh)
			if err != nil {
				errs <- err
				return
			}
			results <- [2]bool{seeded, activated}
		}()
	}
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		t.Fatalf("concurrent seed: %v", err)
	}
	inserted, activations := 0, 0
	for result := range results {
		if result[0] {
			inserted++
		}
		if result[1] {
			activations++
		}
	}
	if inserted != 1 {
		t.Fatalf("concurrent seeders inserted %d rows want 1", inserted)
	}
	if activations != 0 {
		t.Fatalf("concurrent seeders activated the fresh revision %d times; the floor stays active", activations)
	}
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.parameter_catalog_revision WHERE digest=$1`, digest).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rows for the concurrent digest=%d want 1", rows)
	}
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.parameter_catalog_revision WHERE is_active`).Scan(&activeRows); err != nil {
		t.Fatal(err)
	}
	if activeRows != 1 {
		t.Fatalf("active revisions after concurrent seeding=%d want exactly 1", activeRows)
	}
}

func TestActivateCatalogRevision(t *testing.T) {
	db, ctx := scratchDB(t, "activate_catalog_revision")
	seedFloorActive(t, db, ctx)

	doc, digest, _ := customCatalogDocument(t)

	seeded, activated, err := db.SeedCatalogRevision(ctx, CatalogRevision{
		Digest:        digest,
		SchemaVersion: paramcatalog.SchemaVersion,
		DocumentJSON:  doc,
		Source:        CatalogRevisionSourceImport,
		CreatedBy:     "integration-test",
	})
	if err != nil {
		t.Fatalf("seed custom revision: %v", err)
	}
	if !seeded {
		t.Fatal("the custom revision must be inserted")
	}
	if activated {
		t.Fatal("the seeder must not replace an active revision")
	}

	if err := db.ActivateCatalogRevision(ctx, digest); err != nil {
		t.Fatalf("activate custom revision: %v", err)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil {
		t.Fatalf("read the active revision: %v", err)
	}
	if !found || active.Digest != digest {
		t.Fatalf("active digest=%q found=%t want %q", active.Digest, found, digest)
	}
	if !bytes.Equal(active.DocumentJSON, doc) {
		t.Fatal("the active revision document is not the canonical document that was seeded")
	}

	// Re-activating the active revision is a no-op and keeps exactly one row
	// active.
	if err := db.ActivateCatalogRevision(ctx, digest); err != nil {
		t.Fatalf("re-activate the active revision: %v", err)
	}
	var activeRows int
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.parameter_catalog_revision WHERE is_active`).Scan(&activeRows); err != nil {
		t.Fatal(err)
	}
	if activeRows != 1 {
		t.Fatalf("active revisions=%d want exactly 1", activeRows)
	}

	// The list is metadata only and newest first.
	list, err := db.ListCatalogRevisions(ctx)
	if err != nil {
		t.Fatalf("list revisions: %v", err)
	}
	listed := false
	for i, rev := range list {
		if rev.DocumentJSON != nil {
			t.Fatalf("list revision %s carries the document; the list must omit it", rev.Digest)
		}
		if i > 0 && list[i-1].CreatedAt.Before(rev.CreatedAt) {
			t.Fatalf("list is not newest first at index %d", i)
		}
		if rev.Digest == digest {
			listed = true
			if !rev.IsActive {
				t.Fatal("the listed custom revision must be active")
			}
		}
	}
	if !listed {
		t.Fatal("the custom revision is missing from ListCatalogRevisions")
	}

	missing := strings.Repeat("0", 64)
	if err := db.ActivateCatalogRevision(ctx, missing); !errors.Is(err, ErrCatalogRevisionNotFound) {
		t.Fatalf("activating a missing digest: got %v want ErrCatalogRevisionNotFound", err)
	}
}

func TestCatalogRevisionCorruptRejected(t *testing.T) {
	db, ctx := scratchDB(t, "catalog_revision_corrupt")
	seedFloorActive(t, db, ctx)

	doc, digest, _ := customCatalogDocument(t)

	// A pretty-printed document parses and canonicalizes to the same digest,
	// but its stored bytes are not the canonical form. The store never writes
	// such a row; this simulates drift or direct database corruption.
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, doc, "", "  "); err != nil {
		t.Fatalf("indent canonical document: %v", err)
	}
	if bytes.Equal(pretty.Bytes(), doc) {
		t.Fatal("the corrupt fixture must differ from the canonical document")
	}
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.parameter_catalog_revision
			(digest, schema_version, document_json, source, created_by)
		VALUES ($1,$2,$3,'test','integration-test')`,
		digest, paramcatalog.SchemaVersion, pretty.String()); err != nil {
		t.Fatalf("insert corrupt revision: %v", err)
	}

	rev, found, err := db.GetCatalogRevision(ctx, digest)
	if !found {
		t.Fatal("the corrupt row must still be found by digest")
	}
	if !errors.Is(err, ErrCatalogRevisionInvalid) {
		t.Fatalf("GetCatalogRevision: got %v want ErrCatalogRevisionInvalid", err)
	}
	if rev.Digest != digest {
		t.Fatalf("reported digest=%q want %q", rev.Digest, digest)
	}

	// Make the corrupt row active with raw SQL (ActivateCatalogRevision would
	// reject it) and assert the active read fails closed instead of serving a
	// partial or drifted catalog.
	if _, err := db.Pool.Exec(ctx,
		`UPDATE rm.parameter_catalog_revision SET is_active=false WHERE is_active`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx,
		`UPDATE rm.parameter_catalog_revision SET is_active=true WHERE digest=$1`, digest); err != nil {
		t.Fatal(err)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if !found {
		t.Fatal("the corrupt row is active and must be reported as found")
	}
	if !errors.Is(err, ErrCatalogRevisionInvalid) {
		t.Fatalf("ActiveCatalogRevision: got %v want ErrCatalogRevisionInvalid", err)
	}
	if active.Digest != digest {
		t.Fatalf("reported active digest=%q want %q", active.Digest, digest)
	}
}
