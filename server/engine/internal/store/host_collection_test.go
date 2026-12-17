package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// B1: SQLSTATE 42P01 is the only error that degrades the /due read to "no
// transition detection". Everything else must stay a real error.
func TestIsUndefinedTable(t *testing.T) {
	if !isUndefinedTable(&pgconn.PgError{Code: "42P01"}) {
		t.Fatal("42P01 must classify as an undefined table")
	}
	if !isUndefinedTable(fmt.Errorf("read due inputs: %w", &pgconn.PgError{Code: "42P01"})) {
		t.Fatal("a wrapped 42P01 must classify as an undefined table")
	}
	if isUndefinedTable(&pgconn.PgError{Code: "42703"}) {
		t.Fatal("an undefined column must not be swallowed")
	}
	if isUndefinedTable(errors.New("connection refused")) || isUndefinedTable(nil) {
		t.Fatal("non-Postgres errors must not classify as an undefined table")
	}
}

// newTestPool creates a dedicated database (TEST_DATABASE_URL is the admin DSN)
// with migrations 001..013 applied and 014 absent. Each test gets its own
// database, so tests never replay DDL into one shared schema.
func newTestPool(t *testing.T, label string) (*pgxpool.Pool, context.Context) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping scratch-database regression test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	pool, cleanup, err := testdb.NewScratch(ctx, dsn, label)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if err := testdb.ApplyMigrations(ctx, pool, filepath.Join("..", "..", "migrations"), "014_"); err != nil {
		t.Fatal(err)
	}
	return pool, ctx
}

// B1: the optional rm.host_collection_state table must not take /due down on
// rollback or disaster recovery. The regression runs only against a dedicated
// scratch database; the shared lab table is never dropped.
func TestLoadHostDueInputsToleratesMissingCollectionState(t *testing.T) {
	pool, ctx := newTestPool(t, "missing_collection_state")
	hostID := "it-missing-collection-" + time.Now().UTC().Format("20060102150405.000000000")
	if _, err := pool.Exec(ctx, `INSERT INTO rm.host (host_id, display_name, state_doc) VALUES ($1,$1,'{"dimensions":{}}'::jsonb)`, hostID); err != nil {
		t.Fatalf("seed scratch host: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})

	db := &DB{Pool: pool}
	got, err := db.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		t.Fatalf("a missing collection state table must not fail the read: %v", err)
	}
	if !got.CollectionStateDegraded {
		t.Fatal("the read must report CollectionStateDegraded when the table is missing")
	}
	if got.HasCollectionState || got.CollectionDigest != "" {
		t.Fatalf("degraded read must not invent a collection row: %+v", got)
	}
	if len(got.State) == 0 {
		t.Fatal("degraded read must still return the host state document")
	}
	if _, err := db.LoadHostDueInputs(ctx, hostID+"-missing"); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("unknown host in degraded mode = %v, want ErrHostNotFound", err)
	}
}

// S-1: migration 014 upgrades a database that already ran the pre-merge shape
// with transition_key. The ALTER drops the column and the writer then works
// without a 23502 (NOT NULL) failure.
func TestCollectionStateMigrationUpgradesTransitionKey(t *testing.T) {
	pool, ctx := newTestPool(t, "upgrade_transition_key")
	if _, err := pool.Exec(ctx, `
		CREATE TABLE rm.host_collection_state (
			host_id        text PRIMARY KEY REFERENCES rm.host (host_id) ON DELETE CASCADE,
			digest         text NOT NULL,
			transition_key text NOT NULL,
			state          text NOT NULL CHECK (state IN ('collecting','ready')),
			release_id     text NOT NULL DEFAULT '',
			requirements   jsonb NOT NULL DEFAULT '[]'::jsonb,
			updated_at     timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create pre-merge collection table: %v", err)
	}
	migrationsDir := filepath.Join("..", "..", "migrations")
	if err := testdb.ApplyMigrationFile(ctx, pool, migrationsDir, "014_collection_state.sql"); err != nil {
		t.Fatalf("apply migration 014: %v", err)
	}
	var columns int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema='rm' AND table_name='host_collection_state' AND column_name='transition_key'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatal("migration 014 must drop the pre-merge transition_key column")
	}

	hostID := "it-upgrade-" + time.Now().UTC().Format("20060102150405.000000000")
	if _, err := pool.Exec(ctx, `INSERT INTO rm.host (host_id, display_name, state_doc) VALUES ($1,$1,'{"dimensions":{}}'::jsonb)`, hostID); err != nil {
		t.Fatalf("seed scratch host: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM rm.audit_event WHERE subject=$1`, hostID)
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})
	db := &DB{Pool: pool}
	wrote, err := db.RecordCollectionTransition(ctx, hostID,
		CollectionSnapshot{},
		CollectionSnapshot{Digest: "sha256:upgrade", State: "collecting", ReleaseID: "r1", Requirements: nil},
		[]byte(`{"state":"collecting","digest":"sha256:upgrade","requirements":[],"truncated":false,"trigger":"initial"}`))
	if err != nil {
		t.Fatalf("writer after migration upgrade: %v", err)
	}
	if !wrote {
		t.Fatal("writer after migration upgrade must persist the first transition")
	}
	var digest string
	if err := pool.QueryRow(ctx, `SELECT digest FROM rm.host_collection_state WHERE host_id=$1`, hostID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if digest != "sha256:upgrade" {
		t.Fatalf("stored digest = %q, want sha256:upgrade", digest)
	}
}
