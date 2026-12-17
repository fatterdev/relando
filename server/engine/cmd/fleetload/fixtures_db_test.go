package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestCleanupOwnsAllFixtureIDs pins the fixed ownership contract: a later run
// with fewer releases still removes the releases, requirements and entries a
// previous -releases 3 (or -keep) run left behind, so `-releases 1` never aborts
// on a "foreign" fixture release.
//
// Residual: the lab is shared, so a concurrent real fleetload run against the
// same database fails closed on foreign rows (acceptable; do not run both).
func TestCleanupOwnsAllFixtureIDs(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL unset; skipping database-backed fixture test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	// Cleanup order is LIFO: the fixture cleanup (registered below) must run
	// before the pool closes, or a failure before the explicit cleanup would
	// leave fx* rows behind and the next load run would abort on them.
	t.Cleanup(pool.Close)

	prefix := fmt.Sprintf("fx%d", time.Now().UnixNano()%1_000_000_000)
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("count (%s): %v", query, err)
		}
		return n
	}
	// Only the fixture's own requirement links are counted: the lab is shared
	// with other DB-backed packages and global row counts drift under them.
	ownedRequirementIDs := func() []string {
		t.Helper()
		rows, err := pool.Query(ctx, `
			SELECT requirement_id FROM rm.release_requires
			WHERE release_id = ANY($1::uuid[]) AND requirement_id IS NOT NULL`,
			fixtureReleaseIDs(fixtureMaxReleases))
		if err != nil {
			t.Fatalf("read owned requirement ids: %v", err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatalf("scan owned requirement id: %v", err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("read owned requirement ids: %v", err)
		}
		return out
	}

	three, err := buildFixtureSet(prefix, 6, 3, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildFixtureSet R=3: %v", err)
	}
	if err := seedFixtures(ctx, pool, three); err != nil {
		t.Fatalf("seed R=3: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		_ = cleanupFixtures(cleanupCtx, pool, prefix)
	})
	if got := count(`SELECT count(*) FROM rm.release WHERE release_id = ANY($1::uuid[])`, fixtureReleaseIDs(fixtureMaxReleases)); got != 3 {
		t.Fatalf("R=3 seed releases = %d, want 3", got)
	}
	threeRequirements := ownedRequirementIDs()
	if len(threeRequirements) != 3 {
		t.Fatalf("R=3 seed owned requirements = %d, want 3", len(threeRequirements))
	}

	// A later R=1 run owns (and removes) the R=3 leftovers.
	one, err := buildFixtureSet(prefix, 6, 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildFixtureSet R=1: %v", err)
	}
	if err := seedFixtures(ctx, pool, one); err != nil {
		t.Fatalf("seed R=1: %v", err)
	}
	if got := count(`SELECT count(*) FROM rm.release WHERE release_id = ANY($1::uuid[])`, fixtureReleaseIDs(fixtureMaxReleases)); got != 1 {
		t.Fatalf("R=1 seed releases = %d, want 1 (R=3 leftovers must be removed)", got)
	}
	if got := count(`SELECT count(*) FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, fixtureEntryIDs(prefix, fixtureMaxReleases)); got != len(fixtureBaseEntryIDs(prefix)) {
		t.Fatalf("R=1 seed entries = %d, want %d", got, len(fixtureBaseEntryIDs(prefix)))
	}
	if got := ownedRequirementIDs(); len(got) != 0 {
		t.Fatalf("R=1 seed left %d owned requirement links, want 0 (R=1 has no predicates)", len(got))
	}
	if got := count(`SELECT count(*) FROM rm.requirement WHERE requirement_id = ANY($1::uuid[])`, threeRequirements); got != 0 {
		t.Fatalf("R=1 seed left %d R=3 requirement rows, want 0", got)
	}

	// Cleanup from the R=1 run still removes every owned id and requirement.
	if err := cleanupFixtures(ctx, pool, prefix); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	for _, check := range []struct {
		query string
		args  []any
		want  int
	}{
		{`SELECT count(*) FROM rm.release WHERE release_id = ANY($1::uuid[])`, []any{fixtureReleaseIDs(fixtureMaxReleases)}, 0},
		{`SELECT count(*) FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, []any{fixtureEntryIDs(prefix, fixtureMaxReleases)}, 0},
		{`SELECT count(*) FROM rm.release_requires WHERE release_id = ANY($1::uuid[])`, []any{fixtureReleaseIDs(fixtureMaxReleases)}, 0},
		{`SELECT count(*) FROM rm.host WHERE host_id LIKE $1`, []any{hostIDPattern(prefix)}, 0},
		{`SELECT count(*) FROM rm.requirement WHERE requirement_id = ANY($1::uuid[])`, []any{threeRequirements}, 0},
	} {
		if got := count(check.query, check.args...); got != check.want {
			t.Fatalf("after cleanup: %s = %d, want %d", check.query, got, check.want)
		}
	}
}
