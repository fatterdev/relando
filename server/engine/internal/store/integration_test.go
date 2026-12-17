package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func integrationDB(t *testing.T) *DB {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL unset; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	db, err := Connect(ctx)
	if err != nil {
		t.Skipf("database unavailable: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func TestTransitionJobIdempotent(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()

	hostID := "it-host-" + uuid.NewString()
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{"sql.shared":51}}`)); err != nil {
		t.Fatal(err)
	}

	jobID := uuid.New()
	transitionID := uuid.New()

	if err := db.TransitionJob(ctx, hostID, jobID, transitionID, "queued", nil, false); err != nil {
		t.Fatalf("first transition: %v", err)
	}
	if err := db.TransitionJob(ctx, hostID, jobID, transitionID, "queued", nil, false); err != nil {
		t.Fatalf("duplicate transitionId must be idempotent: %v", err)
	}

	var state string
	var got *uuid.UUID
	err := db.Pool.QueryRow(ctx,
		`SELECT state, transition_id FROM rm.install_job WHERE job_id=$1`, jobID,
	).Scan(&state, &got)
	if err != nil {
		t.Fatal(err)
	}
	if state != "queued" {
		t.Fatalf("state=%q want queued", state)
	}
	if got == nil || *got != transitionID {
		t.Fatalf("transition_id=%v want %v", got, transitionID)
	}
}

func TestPublishAndListCatalog(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()

	entryID := "it-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 800000
	by := "integration"
	when, _ := json.Marshal(map[string]any{
		"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal}},
	})
	adv, _ := json.Marshal(map[string]any{"sql.shared": uniqueVal + 1})
	row := CatalogRow{
		EntryID:     entryID,
		Rev:         0,
		Family:      "sql",
		WhenDoc:     when,
		RequiresDoc: json.RawMessage(`{}`),
		AdvancesDoc: adv,
		OfferMode:   "always",
		StartMode:   "unattended",
		Priority:    10,
		ExecutorRef: ExecutorRef{ID: "exec.statement_batch", Rev: 1},
		PublishedBy: &by,
	}
	if err := db.PublishCatalog(ctx, row); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListCatalog(ctx, "sql")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.EntryID == entryID {
			found = true
			if r.Family != "sql" || r.ExecutorRef.ID != "exec.statement_batch" {
				t.Fatalf("unexpected row %+v", r)
			}
			break
		}
	}
	if !found {
		t.Fatalf("published entry %s not listed", entryID)
	}
}
