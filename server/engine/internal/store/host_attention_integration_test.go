package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// O7: the attention row is a compare-and-set projection, not a heartbeat. A
// first observation inserts, a steady observation writes nothing, a stale
// observation cannot regress a newer row, and a lost CAS is a no-op.
func TestHostAttentionRoundTripAndCAS(t *testing.T) {
	db, ctx := scratchDB(t, "host_attention")
	hostID := "attention-host"

	prev, err := db.GetHostAttention(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Exists || prev.State != "" || len(prev.Attention) != 0 {
		t.Fatalf("first read = %+v, want a missing row", prev)
	}

	now := time.Now().UTC()
	first := HostAttention{
		HostID: hostID, State: "partial",
		Attention: []string{"host.stale", "host.failed", "host.stale"},
	}
	wrote, err := db.PutHostAttention(ctx, prev, first, now)
	if err != nil || !wrote {
		t.Fatalf("first put: wrote=%v err=%v", wrote, err)
	}
	stored, err := db.GetHostAttention(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Exists || stored.State != "partial" {
		t.Fatalf("stored = %+v", stored)
	}
	if len(stored.Attention) != 2 || stored.Attention[0] != "host.failed" || stored.Attention[1] != "host.stale" {
		t.Fatalf("attention is not a sorted set: %v", stored.Attention)
	}

	// A second insert for the same host (first-observation race) is a no-op.
	wrote, err = db.PutHostAttention(ctx, prev, first, now.Add(time.Second))
	if err != nil || wrote {
		t.Fatalf("duplicate first put: wrote=%v err=%v, want a no-op", wrote, err)
	}

	// Steady: same state and set, no write.
	steady := HostAttention{HostID: hostID, State: "partial", Attention: stored.Attention, Exists: true}
	wrote, err = db.PutHostAttention(ctx, stored, steady, now.Add(2*time.Second))
	if err != nil || wrote {
		t.Fatalf("steady put: wrote=%v err=%v, want a no-op", wrote, err)
	}

	// A stale observation (older than the persisted updated_at) is rejected.
	older := HostAttention{HostID: hostID, State: "failed", Attention: []string{"host.failed"}, Exists: true}
	wrote, err = db.PutHostAttention(ctx, stored, older, now.Add(-time.Minute))
	if err != nil || wrote {
		t.Fatalf("stale put: wrote=%v err=%v, want a no-op", wrote, err)
	}
	if got, _ := db.GetHostAttention(ctx, hostID); got.State != "partial" {
		t.Fatalf("stale observation overwrote state: %+v", got)
	}

	// A CAS against a previous value another writer moved is rejected.
	wrongPrev := HostAttention{HostID: hostID, State: "queued", Attention: []string{"host.stale"}, Exists: true}
	next := HostAttention{HostID: hostID, State: "failed", Attention: []string{"host.failed"}, Exists: true}
	wrote, err = db.PutHostAttention(ctx, wrongPrev, next, now.Add(3*time.Second))
	if err != nil || wrote {
		t.Fatalf("wrong-prev put: wrote=%v err=%v, want a no-op", wrote, err)
	}

	// The real previous value writes the change once.
	wrote, err = db.PutHostAttention(ctx, stored, next, now.Add(4*time.Second))
	if err != nil || !wrote {
		t.Fatalf("real put: wrote=%v err=%v", wrote, err)
	}
	wrote, err = db.PutHostAttention(ctx, stored, next, now.Add(5*time.Second))
	if err != nil || wrote {
		t.Fatalf("replayed put: wrote=%v err=%v, want a no-op", wrote, err)
	}
	final, err := db.GetHostAttention(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if final.State != "failed" || len(final.Attention) != 1 || final.Attention[0] != "host.failed" {
		t.Fatalf("final = %+v", final)
	}

	// Empty sets are persisted as [] and round-trip.
	clear := HostAttention{HostID: hostID, State: "satisfied", Attention: []string{}, Exists: true}
	wrote, err = db.PutHostAttention(ctx, final, clear, now.Add(6*time.Second))
	if err != nil || !wrote {
		t.Fatalf("clear put: wrote=%v err=%v", wrote, err)
	}
	if got, _ := db.GetHostAttention(ctx, hostID); got.Exists && len(got.Attention) != 0 {
		t.Fatalf("cleared attention = %v, want empty", got.Attention)
	}

	// Fail-closed inputs.
	if _, err := db.PutHostAttention(ctx, HostAttention{}, HostAttention{HostID: "", State: "partial"}, now); err == nil {
		t.Fatal("empty hostId must fail closed")
	}
	if _, err := db.PutHostAttention(ctx, HostAttention{}, HostAttention{HostID: hostID}, now); err == nil {
		t.Fatal("empty state must fail closed")
	}
	if _, err := db.PutHostAttention(ctx, HostAttention{}, HostAttention{HostID: hostID, State: "partial"}, time.Time{}); err == nil {
		t.Fatal("zero observation time must fail closed")
	}
}

// A database without migration 023 degrades to ErrHostAttentionUnavailable
// instead of failing /due or a state report.
func TestHostAttentionMissingTableDegrades(t *testing.T) {
	db, ctx := scratchDB(t, "host_attention_missing")
	if _, err := db.Pool.Exec(ctx, `DROP TABLE rm.host_attention`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetHostAttention(ctx, "host-a"); !errors.Is(err, ErrHostAttentionUnavailable) {
		t.Fatalf("get err = %v, want ErrHostAttentionUnavailable", err)
	}
	prev := HostAttention{HostID: "host-a"}
	next := HostAttention{HostID: "host-a", State: "partial"}
	if _, err := db.PutHostAttention(ctx, prev, next, time.Now().UTC()); !errors.Is(err, ErrHostAttentionUnavailable) {
		t.Fatalf("put err = %v, want ErrHostAttentionUnavailable", err)
	}
}

// The open-intent read used by the actionStuck attention kind degrades to empty
// without migration 017 and returns only open/acknowledged host rows otherwise.
func TestListOpenOperatorActionsForHostDegrades(t *testing.T) {
	db, ctx := scratchDB(t, "host_attention_actions")
	if _, err := db.Pool.Exec(ctx, `DROP TABLE rm.operator_action`); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListOpenOperatorActionsForHost(ctx, "host-a")
	if err != nil || len(rows) != 0 {
		t.Fatalf("missing table: rows=%d err=%v, want an empty degradation", len(rows), err)
	}
	if _, err := db.ListOpenOperatorActionsForHost(context.Background(), ""); err == nil {
		t.Fatal("empty hostId must fail closed")
	}
}
