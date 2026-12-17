package store_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/store"
)

func TestJournalRoundTrip(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	if err := s.SetJournalDim(ctx, "sql.shared", 51); err != nil {
		t.Fatal(err)
	}
	if err := s.SetJournalDim(ctx, "net.shared", 10); err != nil {
		t.Fatal(err)
	}
	m, err := s.JournalMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m["sql.shared"].(float64) != 51 {
		t.Fatalf("sql.shared=%v", m["sql.shared"])
	}
	if m["net.shared"].(float64) != 10 {
		t.Fatalf("net.shared=%v", m["net.shared"])
	}
}

func TestPlanCacheConfirm(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	plan := []byte(`[{"id":"sql_52"}]`)
	if err := s.SavePlan(ctx, plan, true, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPlan(ctx)
	if err != nil || got == nil {
		t.Fatalf("GetPlan: %v %#v", err, got)
	}
	if !got.NeedsConfirm || got.Confirmed {
		t.Fatalf("flags need=%v conf=%v", got.NeedsConfirm, got.Confirmed)
	}
	if err := s.SetPlanConfirmed(ctx, true); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetPlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Confirmed {
		t.Fatal("expected confirmed")
	}
}

func TestQueueAndLease(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	id, err := s.Enqueue(ctx, store.QueueItem{
		EntryID: "sql_52", Family: "sql", StartMode: "unattended",
		Executor: "exec.statement_batch", AdvancesJSON: json.RawMessage(`{"sql.shared":52}`),
		State: "queued",
	})
	if err != nil || id == 0 {
		t.Fatalf("enqueue: %v id=%d", err, id)
	}
	q, err := s.ListQueue(ctx, "queued")
	if err != nil || len(q) != 1 {
		t.Fatalf("list: %v len=%d", err, len(q))
	}
	ok, err := s.TryAcquireLease(ctx, "agent", time.Minute)
	if err != nil || !ok {
		t.Fatalf("acquire: %v ok=%v", err, ok)
	}
	ok2, err := s.TryAcquireLease(ctx, "other", time.Minute)
	if err != nil || ok2 {
		t.Fatalf("second acquire should fail: %v ok=%v", err, ok2)
	}
	if err := s.ReleaseLease(ctx); err != nil {
		t.Fatal(err)
	}
	ok3, err := s.TryAcquireLease(ctx, "agent", time.Minute)
	if err != nil || !ok3 {
		t.Fatalf("re-acquire: %v ok=%v", err, ok3)
	}
}

func TestRebootCheckpoint(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	if err := s.SetRebootCheckpoint(ctx, "msi_12"); err != nil {
		t.Fatal(err)
	}
	pending, entry, err := s.GetRebootCheckpoint(ctx)
	if err != nil || !pending || entry != "msi_12" {
		t.Fatalf("got pending=%v entry=%q err=%v", pending, entry, err)
	}
	if err := s.ClearRebootCheckpoint(ctx); err != nil {
		t.Fatal(err)
	}
	pending, entry, err = s.GetRebootCheckpoint(ctx)
	if err != nil || pending || entry != "" {
		t.Fatalf("cleared: pending=%v entry=%q err=%v", pending, entry, err)
	}
}

func openTemp(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
