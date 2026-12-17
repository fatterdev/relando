package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/google/uuid"
)

// LoadHostPacingInputs is the one-round-trip admission read for /due: counts,
// start presence, the retry projection and the active override.
func TestLoadHostPacingInputs(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_load_inputs")
	rel := createPacingRelease(t, db, ctx, `{"maxStartsPerDay":2,"maxStartsPerHour":1,"retryBackoffSeconds":60,"maxAttempts":3}`)
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

	starts := []struct {
		host string
		at   time.Time
	}{
		{"host-hour", now.Add(-30 * time.Minute)},
		{"host-day", now.Add(-2 * time.Hour)},
		{"host-yesterday", now.Add(-25 * time.Hour)},
	}
	for _, s := range starts {
		if _, err := db.RecordRolloutStart(ctx, s.host, rel, s.at, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	jobID := uuid.New()
	next := now.Add(10 * time.Minute)
	if _, err := db.RecordRetryFailure(ctx, "host-hour", rel, now.Add(-time.Minute), jobID, next); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host-hour", ReleaseID: rel, Kind: pacing.OverridePacing,
		Reason: "maintenance window", CreatedBy: "op",
		ExpiresAt: timePtr(now.Add(time.Hour)),
	}); err != nil {
		t.Fatal(err)
	}

	got, err := db.LoadHostPacingInputs(ctx, "host-hour", rel, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.StartsToday != 2 || got.StartsThisHour != 1 {
		t.Fatalf("counts = %d today / %d hour, want 2 / 1", got.StartsToday, got.StartsThisHour)
	}
	if !got.Started {
		t.Fatal("host-hour has a start row but Started=false")
	}
	if got.Retry == nil || got.Retry.Attempts != 1 {
		t.Fatalf("retry = %+v, want attempts=1", got.Retry)
	}
	if got.Retry.NextEligibleAt == nil || !got.Retry.NextEligibleAt.Equal(next) {
		t.Fatalf("nextEligibleAt = %v want %v", got.Retry.NextEligibleAt, next)
	}
	if got.Override == nil || got.Override.Kind != pacing.OverridePacing || got.Override.Reason != "maintenance window" {
		t.Fatalf("override = %+v", got.Override)
	}
	if got.Policy.MaxStartsPerDay != 2 || got.Policy.MaxStartsPerHour != 1 ||
		got.Policy.RetryBackoffSeconds != 60 || got.Policy.MaxAttempts != 3 {
		t.Fatalf("policy = %+v", got.Policy)
	}

	fresh, err := db.LoadHostPacingInputs(ctx, "host-new", rel, now)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Started || fresh.Retry != nil || fresh.Override != nil {
		t.Fatalf("new host inputs = %+v, want no start/retry/override", fresh)
	}
	if fresh.StartsToday != 2 {
		t.Fatalf("release counts must not depend on the host: %d", fresh.StartsToday)
	}

	if _, err := db.LoadHostPacingInputs(ctx, "host-new", uuid.NewString(), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown release: err=%v want ErrNotFound", err)
	}
}

// The gauge only reports an open release; a closed or unknown release is
// ErrNotFound so the HTTP layer answers 400.
func TestReleasePacingGaugeOpenAndClosed(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_gauge")
	rel := createPacingRelease(t, db, ctx, `{"maxStartsPerDay":1,"maxStartsPerHour":0}`)
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if _, err := db.RecordRolloutStart(ctx, "host-a", rel, now.Add(-time.Minute), uuid.New()); err != nil {
		t.Fatal(err)
	}
	snap, err := db.ReleasePacingGauge(ctx, rel, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.StartsToday != 1 || snap.StartsThisHour != 1 {
		t.Fatalf("gauge counts = %d / %d", snap.StartsToday, snap.StartsThisHour)
	}
	if snap.NextWindowAt == nil {
		t.Fatal("a 1/day cap with one start must expose the next window")
	}
	if want := pacing.DayStart(now).Add(24 * time.Hour); !snap.NextWindowAt.Equal(want) {
		t.Fatalf("nextWindowAt = %v want %v", snap.NextWindowAt, want)
	}

	id, _ := uuid.Parse(rel)
	if err := db.CloseRelease(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReleasePacingGauge(ctx, rel, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed release gauge: err=%v want ErrNotFound", err)
	}
	if _, err := db.ReleasePacingGauge(ctx, uuid.NewString(), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown release gauge: err=%v want ErrNotFound", err)
	}
}

// SyncPlanInstallJobs stamps the selected release on every job, backfills a
// legacy row without touching its execution state, and never clears an
// association when the caller has no release.
func TestSyncPlanInstallJobsReleaseAssociation(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_job_release")
	hostID := newDueTestHost(t, db, "it-job-rel")
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	relA := createPacingRelease(t, db, ctx, `{}`)
	relB := createPacingRelease(t, db, ctx, `{}`)
	steps := []matcher.Entry{{ID: "it-step-" + uuid.NewString(), Rev: 1}}

	jobs, err := db.SyncPlanInstallJobs(ctx, hostID, relA, steps, "digest-a", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("jobs = %d want 1", len(jobs))
	}
	jobID, err := uuid.Parse(jobs[0]["jobId"].(string))
	if err != nil {
		t.Fatal(err)
	}
	state, digest, releaseID, found, err := db.GetInstallJobPacingRef(ctx, hostID, jobID)
	if err != nil || !found {
		t.Fatalf("pacing ref: found=%v err=%v", found, err)
	}
	if state != "queued" || digest != "digest-a" || releaseID != relA {
		t.Fatalf("ref = %q/%q/%q", state, digest, releaseID)
	}

	// A legacy row with no release_id: simulate by clearing the column, then
	// sync again. The backfill sets the association without changing state.
	if _, err := db.Pool.Exec(ctx, `UPDATE rm.install_job SET release_id=NULL WHERE job_id=$1`, jobID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SyncPlanInstallJobs(ctx, hostID, relA, steps, "digest-a", false, false); err != nil {
		t.Fatal(err)
	}
	_, _, releaseID, _, err = db.GetInstallJobPacingRef(ctx, hostID, jobID)
	if err != nil || releaseID != relA {
		t.Fatalf("backfilled releaseId = %q err=%v", releaseID, err)
	}

	// Selecting another release updates the association (state unchanged).
	if _, err := db.SyncPlanInstallJobs(ctx, hostID, relB, steps, "digest-a", false, false); err != nil {
		t.Fatal(err)
	}
	state, _, releaseID, _, err = db.GetInstallJobPacingRef(ctx, hostID, jobID)
	if err != nil || releaseID != relB || state != "queued" {
		t.Fatalf("relB association = %q/%q err=%v", state, releaseID, err)
	}

	// An empty release argument never clears the association.
	if _, err := db.SyncPlanInstallJobs(ctx, hostID, "", steps, "digest-b", false, false); err != nil {
		t.Fatal(err)
	}
	_, _, releaseID, _, err = db.GetInstallJobPacingRef(ctx, hostID, jobID)
	if err != nil || releaseID != relB {
		t.Fatalf("empty release cleared the association: %q err=%v", releaseID, err)
	}
}

func timePtr(t time.Time) *time.Time { return &t }
