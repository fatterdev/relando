package httpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/fatterdev/relando/server/engine/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

// B1 residual: when rm.host_collection_state is absent, the /due read degrades
// and the writer must not attempt the INSERT (which would fail with 42P01 every
// tick). The regression runs only against a dedicated scratch database;
// TEST_DATABASE_URL is the admin DSN and each test creates its own database.
func TestCollectionTransitionDegradedDoesNotWrite(t *testing.T) {
	pool, ctx := newTestPool(t, "degraded_writer")
	hostID := "it-degraded-writer-" + time.Now().UTC().Format("20060102150405.000000000")
	if _, err := pool.Exec(ctx, `INSERT INTO rm.host (host_id, display_name, state_doc) VALUES ($1,$1,'{"dimensions":{}}'::jsonb)`, hostID); err != nil {
		t.Fatalf("seed scratch host: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM rm.audit_event WHERE subject=$1`, hostID)
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})

	srv := New(&store.DB{Pool: pool}, nil)
	collecting := supply.CollectionState{Requirements: []supply.CollectionRequirement{{
		ParameterID: "db.engine.version", ProviderRef: "ext.demo.probe@1",
		Reason: supply.CollectionReasonMissing,
	}}}
	collecting.Normalize(hostID, "v1")

	// Direct writer call with a collecting projection: without the degraded
	// guard this would attempt the INSERT and fail with 42P01.
	srv.recordCollectionTransition(ctx, hostID, store.HostDueInputs{CollectionStateDegraded: true}, collecting, "")
	counters, _ := srv.Metrics.Snapshot()
	if got := counters[metricCollectionTransitionErrors]; got != 0 {
		t.Fatalf("degraded writer attempted a write: error metric = %d, want 0", got)
	}
	if got := counters[metricCollectionTransitions]; got != 0 {
		t.Fatalf("degraded writer wrote %d transition events, want 0", got)
	}
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.audit_event WHERE subject=$1 AND action='host.collection.transition'`, hostID).Scan(&events); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if events != 0 {
		t.Fatalf("degraded writer wrote %d events, want 0", events)
	}

	// The read paths stay 200 and count the degradation; the writer stays out
	// of the pool, so the transition error metric does not move.
	for i := 1; i <= 2; i++ {
		rr := authedJSON(t, srv, "GET", "/api/rm/v1/hosts/"+hostID+"/due", nil)
		if rr.Code != 200 {
			t.Fatalf("/due %d in degraded mode: code=%d body=%s", i, rr.Code, rr.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatalf("/due %d body: %v", i, err)
		}
		if _, ok := doc["collection"]; !ok {
			t.Fatalf("/due %d missing collection block: %v", i, doc)
		}
		counters, _ = srv.Metrics.Snapshot()
		if got := counters[metricCollectionStateMissing]; got != int64(i) {
			t.Fatalf("/due %d missing metric = %d, want %d", i, got, i)
		}
		if got := counters[metricCollectionTransitionErrors]; got != 0 {
			t.Fatalf("/due %d transition error metric = %d, want 0 (no write attempt)", i, got)
		}
	}

	rr := authedJSON(t, srv, "GET", "/api/rm/v1/hosts/"+hostID+"/parameters", nil)
	if rr.Code != 200 {
		t.Fatalf("/parameters in degraded mode: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var params map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &params); err != nil {
		t.Fatalf("/parameters body: %v", err)
	}
	if _, ok := params["collection"]; !ok {
		t.Fatalf("/parameters missing collection block: %v", params)
	}
	counters, _ = srv.Metrics.Snapshot()
	if got := counters[metricCollectionStateMissing]; got != 3 {
		t.Fatalf("/parameters missing metric = %d, want 3", got)
	}
	if got := counters[metricCollectionTransitionErrors]; got != 0 {
		t.Fatalf("/parameters transition error metric = %d, want 0", got)
	}
	if got := counters[metricCollectionTransitions]; got != 0 {
		t.Fatalf("/parameters wrote %d transition events, want 0", got)
	}
	if events, _ := srv.Metrics.Snapshot(); events[metricCollectionTransitions] != 0 {
		t.Fatalf("degraded mode wrote a transition event: %d", events[metricCollectionTransitions])
	}
}

// newTestPool creates a dedicated database with migrations 001..013 applied
// (014 absent) and returns its pool. TEST_DATABASE_URL is the admin DSN; each
// test gets its own database, so tests never replay DDL into one shared
// schema.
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
