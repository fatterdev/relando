package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/google/uuid"
)

// newDueTestHost creates an isolated host and removes it (with its child rows)
// when the test ends.
func newDueTestHost(t *testing.T, db *DB, prefix string) string {
	t.Helper()
	hostID := prefix + "-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = db.Pool.Exec(context.Background(), `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})
	return hostID
}

// LoadHostDueInputs returns every /due per-host input in one read: the state
// document, observations, applied set, host lock and both confirmed digests.
func TestLoadHostDueInputs(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newDueTestHost(t, db, "it-due")

	state := json.RawMessage(`{"dimensions":{"sql.shared":4242},"appliedEntries":[{"entryId":"it-applied-a","rev":3}]}`)
	if err := db.UpsertHostState(ctx, hostID, state); err != nil {
		t.Fatal(err)
	}
	observedAt := time.Now().UTC().Truncate(time.Millisecond)
	obs := supply.Observation{
		HostID: hostID, ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4315.2", Status: supply.StatusOK, ObservedAt: observedAt,
		ProviderRef: "ext.demo.sqlserver@1", ProviderVersion: "1.0.0",
	}
	if err := db.UpsertParameterObservations(ctx, []supply.Observation{obs}); err != nil {
		t.Fatal(err)
	}
	if changed, err := db.UpsertHostSupplyLock(ctx, hostID, "lock-1"); err != nil || !changed {
		t.Fatalf("first host lock upsert: changed=%v err=%v, want changed", changed, err)
	}
	if _, err := db.ConfirmHostPlan(ctx, hostID, "plan-1", "lock-1", "integration"); err != nil {
		t.Fatal(err)
	}

	got, err := db.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.State) == "" {
		t.Fatalf("state document missing")
	}
	if len(got.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(got.Observations))
	}
	if o := got.Observations[0]; o.ParameterID != "db.engine.version" || o.Value != "16.0.4315.2" || o.ProviderRef != "ext.demo.sqlserver@1" {
		t.Fatalf("observation round trip = %+v", o)
	}
	if !got.Observations[0].ObservedAt.Equal(observedAt) {
		t.Fatalf("observedAt = %v, want %v", got.Observations[0].ObservedAt, observedAt)
	}
	if _, ok := got.Applied["it-applied-a"]; !ok {
		t.Fatalf("applied set = %v, want it-applied-a", got.Applied)
	}
	if !got.HasHostLock || got.HostLockDigest != "lock-1" {
		t.Fatalf("host lock = %q (known %v), want lock-1", got.HostLockDigest, got.HasHostLock)
	}
	if got.ConfirmedPlanDigest != "plan-1" || got.ConfirmedSupplyDigest != "lock-1" {
		t.Fatalf("confirmed digests = %q/%q, want plan-1/lock-1", got.ConfirmedPlanDigest, got.ConfirmedSupplyDigest)
	}
}

func TestLoadHostDueInputsUnknownHost(t *testing.T) {
	db := integrationDB(t)
	_, err := db.LoadHostDueInputs(context.Background(), "it-missing-"+uuid.NewString())
	if !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("unknown host error = %v, want ErrHostNotFound", err)
	}
}

// A steady host lock performs no write: only a changed digest updates the row
// (and bumps updated_at).
func TestUpsertHostSupplyLockConditional(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newDueTestHost(t, db, "it-lock")
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}

	changed, err := db.UpsertHostSupplyLock(ctx, hostID, "lock-a")
	if err != nil || !changed {
		t.Fatalf("insert: changed=%v err=%v, want changed", changed, err)
	}
	var firstUpdated time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.host_supply_lock WHERE host_id=$1`, hostID).Scan(&firstUpdated); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	changed, err = db.UpsertHostSupplyLock(ctx, hostID, "lock-a")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatalf("an unchanged digest must not write")
	}
	var secondUpdated time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.host_supply_lock WHERE host_id=$1`, hostID).Scan(&secondUpdated); err != nil {
		t.Fatal(err)
	}
	if !secondUpdated.Equal(firstUpdated) {
		t.Fatalf("an unchanged digest bumped updated_at: %v -> %v", firstUpdated, secondUpdated)
	}

	changed, err = db.UpsertHostSupplyLock(ctx, hostID, "lock-b")
	if err != nil || !changed {
		t.Fatalf("change: changed=%v err=%v, want changed", changed, err)
	}
	digest, ok, err := db.GetHostSupplyLock(ctx, hostID)
	if err != nil || !ok || digest != "lock-b" {
		t.Fatalf("stored digest = %q (ok %v) err=%v, want lock-b", digest, ok, err)
	}
}

// An unchanged plan syncs without writing and returns the same job rows.
func TestSyncPlanInstallJobsSteadyStateNoWrites(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	hostID := newDueTestHost(t, db, "it-jobs")
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	steps := []matcher.Entry{{ID: "it-step-" + uuid.NewString(), Rev: 1}}

	jobs, err := db.SyncPlanInstallJobs(ctx, hostID, "", steps, "digest-1", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("jobs after the first sync = %d, want 1", len(jobs))
	}
	var firstUpdated time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.install_job WHERE host_id=$1`, hostID).Scan(&firstUpdated); err != nil {
		t.Fatal(err)
	}

	time.Sleep(10 * time.Millisecond)
	again, err := db.SyncPlanInstallJobs(ctx, hostID, "", steps, "digest-1", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(jobs, again) {
		t.Fatalf("steady sync changed the returned jobs: %v -> %v", jobs, again)
	}
	var secondUpdated time.Time
	if err := db.Pool.QueryRow(ctx, `SELECT updated_at FROM rm.install_job WHERE host_id=$1`, hostID).Scan(&secondUpdated); err != nil {
		t.Fatal(err)
	}
	if !secondUpdated.Equal(firstUpdated) {
		t.Fatalf("a steady sync wrote the job: updated_at %v -> %v", firstUpdated, secondUpdated)
	}

	changed, err := db.SyncPlanInstallJobs(ctx, hostID, "", steps, "digest-2", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 1 {
		t.Fatalf("jobs after the digest change = %d, want 1", len(changed))
	}
	if digest, _ := changed[0]["planDigest"].(string); digest != "digest-2" {
		t.Fatalf("planDigest after the digest change = %q, want digest-2", digest)
	}
}
