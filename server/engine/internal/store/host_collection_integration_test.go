package store

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func newCollectionTestHost(t *testing.T, db *DB) string {
	t.Helper()
	hostID := "it-collection-" + uuid.NewString()
	if err := db.UpsertHostState(context.Background(), hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = db.Pool.Exec(ctx, `DELETE FROM rm.audit_event WHERE subject=$1`, hostID)
		_, _ = db.Pool.Exec(ctx, `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})
	return hostID
}

func collectionEventCount(t *testing.T, db *DB, hostID string) int {
	t.Helper()
	var count int
	if err := db.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM rm.audit_event
		WHERE subject=$1 AND action='host.collection.transition'`, hostID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func collectionSnapshotFor(digest, state, releaseID string, hasRow bool) CollectionSnapshot {
	return CollectionSnapshot{
		Digest:       digest,
		State:        state,
		ReleaseID:    releaseID,
		Requirements: json.RawMessage("[]"),
		HasRow:       hasRow,
	}
}

func collectionPayload() json.RawMessage {
	return json.RawMessage(`{"state":"collecting","digest":"sha256:next","requirements":[],"truncated":false,"trigger":"initial"}`)
}

// A1/A2/A4: the first write emits one event; a duplicate write with the same
// digest is a no-op; a real transition emits exactly one more event.
func TestRecordCollectionTransitionFirstSteadyAndTransition(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newCollectionTestHost(t, db)

	next := collectionSnapshotFor("sha256:d1", "collecting", "release-1", false)
	next.Requirements = json.RawMessage(`[{"parameterId":"db.engine.version","providerRef":"ext.a@1","reason":"missing"}]`)
	wrote, err := db.RecordCollectionTransition(ctx, hostID, CollectionSnapshot{}, next, collectionPayload())
	if err != nil || !wrote {
		t.Fatalf("first transition: wrote=%v err=%v, want wrote", wrote, err)
	}
	if got := collectionEventCount(t, db, hostID); got != 1 {
		t.Fatalf("events after first write = %d, want 1", got)
	}
	loaded, err := db.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.HasCollectionState || loaded.CollectionDigest != "sha256:d1" ||
		loaded.CollectionState != "collecting" || loaded.CollectionReleaseID != "release-1" {
		t.Fatalf("persisted collection row = %+v", loaded)
	}
	var storedRequirements []map[string]any
	if err := json.Unmarshal(loaded.CollectionRequirements, &storedRequirements); err != nil {
		t.Fatalf("stored requirements: %v", err)
	}
	if len(storedRequirements) != 1 || storedRequirements[0]["parameterId"] != "db.engine.version" {
		t.Fatalf("stored requirements = %v", storedRequirements)
	}
	var updatedAt time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.host_collection_state WHERE host_id=$1`, hostID).Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}

	// Duplicate retry: the CAS rejects the same digest and writes no event.
	time.Sleep(10 * time.Millisecond)
	wrote, err = db.RecordCollectionTransition(ctx, hostID, loaded.CollectionSnapshot(), collectionSnapshotFor("sha256:d1", "collecting", "release-1", true), collectionPayload())
	if err != nil {
		t.Fatal(err)
	}
	if wrote {
		t.Fatal("an unchanged digest must not write")
	}
	if got := collectionEventCount(t, db, hostID); got != 1 {
		t.Fatalf("events after duplicate = %d, want 1", got)
	}
	var afterDuplicate time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.host_collection_state WHERE host_id=$1`, hostID).Scan(&afterDuplicate); err != nil {
		t.Fatal(err)
	}
	if !afterDuplicate.Equal(updatedAt) {
		t.Fatalf("duplicate retry bumped updated_at: %v -> %v", updatedAt, afterDuplicate)
	}

	// A real transition writes once and records previousState.
	ready := collectionSnapshotFor("sha256:d2", "ready", "release-1", true)
	wrote, err = db.RecordCollectionTransition(ctx, hostID, loaded.CollectionSnapshot(), ready, json.RawMessage(`{"state":"ready","trigger":"observation"}`))
	if err != nil || !wrote {
		t.Fatalf("transition: wrote=%v err=%v, want wrote", wrote, err)
	}
	if got := collectionEventCount(t, db, hostID); got != 2 {
		t.Fatalf("events after transition = %d, want 2", got)
	}
	loaded, err = db.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CollectionState != "ready" || loaded.CollectionDigest != "sha256:d2" {
		t.Fatalf("persisted ready row = %+v", loaded)
	}
}

// A4: a stale retry computed against an older digest loses the CAS and cannot
// overwrite a newer projection or duplicate an event.
func TestRecordCollectionTransitionStaleRetryLosesCAS(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newCollectionTestHost(t, db)

	first := collectionSnapshotFor("sha256:d1", "collecting", "r1", false)
	if wrote, err := db.RecordCollectionTransition(ctx, hostID, CollectionSnapshot{}, first, collectionPayload()); err != nil || !wrote {
		t.Fatalf("first write: wrote=%v err=%v", wrote, err)
	}
	// A second request read before the first commit still believes no row
	// exists; its insert conflicts and its CAS on "" fails.
	loser := collectionSnapshotFor("sha256:d2", "collecting", "r1", false)
	wrote, err := db.RecordCollectionTransition(ctx, hostID, CollectionSnapshot{}, loser, collectionPayload())
	if err != nil {
		t.Fatal(err)
	}
	if wrote {
		t.Fatal("a stale insert must not overwrite the committed row")
	}
	// A request that read d1 but computed d3 after another writer moved the row
	// to d2 also loses; the next tick converges with prev=d2.
	moved := collectionSnapshotFor("sha256:d2", "collecting", "r1", true)
	if wrote, err := db.RecordCollectionTransition(ctx, hostID, collectionSnapshotFor("sha256:d1", "collecting", "r1", true), moved, collectionPayload()); err != nil || !wrote {
		t.Fatalf("second writer: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := db.RecordCollectionTransition(ctx, hostID, collectionSnapshotFor("sha256:d1", "collecting", "r1", true), collectionSnapshotFor("sha256:d3", "collecting", "r1", true), collectionPayload()); err != nil || wrote {
		t.Fatalf("stale writer: wrote=%v err=%v, want no write", wrote, err)
	}
	if got := collectionEventCount(t, db, hostID); got != 2 {
		t.Fatalf("events = %d, want 2 (one per persisted transition)", got)
	}
	loaded, err := db.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CollectionDigest != "sha256:d2" {
		t.Fatalf("stored digest = %q, want sha256:d2", loaded.CollectionDigest)
	}
}

// A4: two concurrent writers for one host produce exactly one row and one
// event. Run with -race for the in-process half.
func TestRecordCollectionTransitionConcurrent(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newCollectionTestHost(t, db)

	next := collectionSnapshotFor("sha256:c1", "collecting", "r1", false)
	var wg sync.WaitGroup
	results := make([]bool, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = db.RecordCollectionTransition(ctx, hostID, CollectionSnapshot{}, next, collectionPayload())
		}(i)
	}
	wg.Wait()
	wrote := 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("writer %d: %v", i, errs[i])
		}
		if results[i] {
			wrote++
		}
	}
	if wrote != 1 {
		t.Fatalf("concurrent first writers = %d, want exactly 1", wrote)
	}
	if got := collectionEventCount(t, db, hostID); got != 1 {
		t.Fatalf("events = %d, want 1", got)
	}

	// Two concurrent writers that read c1 and compute different digests: the
	// row lock serializes them, the loser's CAS fails, one event is written.
	prev := collectionSnapshotFor("sha256:c1", "collecting", "r1", true)
	digests := []string{"sha256:c2", "sha256:c3"}
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = db.RecordCollectionTransition(ctx, hostID, prev, collectionSnapshotFor(digests[i], "collecting", "r1", true), collectionPayload())
		}(i)
	}
	wg.Wait()
	wrote = 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("writer %d: %v", i, errs[i])
		}
		if results[i] {
			wrote++
		}
	}
	if wrote != 1 {
		t.Fatalf("concurrent transition writers = %d, want exactly 1", wrote)
	}
	if got := collectionEventCount(t, db, hostID); got != 2 {
		t.Fatalf("events = %d, want 2", got)
	}
}
