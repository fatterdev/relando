package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/testdb"
)

// scratchDB creates a dedicated database for one test with every migration
// applied, so a test can mutate the active catalog revision, admission rows and
// pacing state without touching the shared lab database or racing another
// package that runs in parallel.
//
// TEST_DATABASE_URL is the admin DSN: the scratch database is created on that
// server and dropped when the test ends. Without it the test skips instead of
// mutating the shared database.
func scratchDB(t *testing.T, label string) (*DB, context.Context) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping scratch-database integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	pool, cleanup, err := testdb.NewScratch(ctx, dsn, label)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if err := testdb.ApplyMigrations(ctx, pool, filepath.Join("..", "..", "migrations"), ""); err != nil {
		t.Fatal(err)
	}
	return &DB{Pool: pool}, ctx
}
