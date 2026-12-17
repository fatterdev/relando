package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/testdb"
	"github.com/google/uuid"
)

func createPacingRelease(t *testing.T, db *DB, ctx context.Context, policyDoc string) string {
	t.Helper()
	id, err := db.CreateRelease(ctx, "pacing-"+uuid.NewString(), "pacing-test", json.RawMessage(policyDoc), nil)
	if err != nil {
		t.Fatalf("create pacing release: %v", err)
	}
	return id.String()
}

func TestRecordRolloutStartIdempotent(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_start_idempotent")
	rel := createPacingRelease(t, db, ctx, `{}`)
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	job1 := uuid.New()

	inserted, err := db.RecordRolloutStart(ctx, "host-a", rel, base, job1)
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first start must insert")
	}

	// A retry/duplicate must not overwrite the first start.
	inserted, err = db.RecordRolloutStart(ctx, "host-a", rel, base.Add(time.Hour), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("duplicate start must not insert")
	}

	got, found, err := db.GetRolloutStart(ctx, "host-a", rel)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("start row not found")
	}
	if !got.StartedAt.Equal(base) {
		t.Fatalf("startedAt = %v want %v", got.StartedAt, base)
	}
	if got.JobID == nil || *got.JobID != job1 {
		t.Fatalf("jobID = %v want %v", got.JobID, job1)
	}

	// uuid.Nil is stored as NULL, not as the zero UUID.
	inserted, err = db.RecordRolloutStart(ctx, "host-nil", rel, base, uuid.Nil)
	if err != nil || !inserted {
		t.Fatalf("nil job start: inserted=%v err=%v", inserted, err)
	}
	nilJob, found, err := db.GetRolloutStart(ctx, "host-nil", rel)
	if err != nil || !found {
		t.Fatalf("nil job row: found=%v err=%v", found, err)
	}
	if nilJob.JobID != nil {
		t.Fatalf("nil jobID = %v want NULL", nilJob.JobID)
	}
}

func TestRecordRolloutStartConcurrent(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_start_concurrent")
	rel := createPacingRelease(t, db, ctx, `{}`)
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

	const n = 24
	var inserted atomic.Int32
	errCh := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, err := db.RecordRolloutStart(ctx, "host-c", rel, base.Add(time.Duration(i)*time.Second), uuid.New())
			if err != nil {
				errCh <- err
				return
			}
			if ok {
				inserted.Add(1)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent start: %v", err)
	}
	if got := inserted.Load(); got != 1 {
		t.Fatalf("concurrent inserts = %d want 1", got)
	}
	count, err := db.CountStartsForRelease(ctx, rel, base.Add(-time.Hour), base.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("start count = %d want 1", count)
	}
}

func TestCountStartsForReleaseDayAndHour(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_counts")
	rel := createPacingRelease(t, db, ctx, `{}`)
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	dayFrom, dayTo := pacing.DayBounds(now)
	hourFrom, hourTo := pacing.HourBounds(now)

	starts := []struct {
		host string
		at   time.Time
	}{
		{"h-midnight", dayFrom},                         // day only
		{"h-2h", now.Add(-2 * time.Hour)},               // day only
		{"h-1h-boundary", hourFrom},                     // exactly 60m old: day only
		{"h-1h-minus", hourFrom.Add(-time.Microsecond)}, // day only
		{"h-30m", now.Add(-30 * time.Minute)},           // day and hour
		{"h-now", now},                                  // day and hour
		{"h-future", now.Add(time.Hour)},                // outside both
		{"h-yesterday", dayFrom.Add(-time.Microsecond)}, // outside both
	}
	for _, s := range starts {
		if _, err := db.RecordRolloutStart(ctx, s.host, rel, s.at, uuid.New()); err != nil {
			t.Fatalf("record %s: %v", s.host, err)
		}
	}

	dayCount, err := db.CountStartsForRelease(ctx, rel, dayFrom, dayTo)
	if err != nil {
		t.Fatal(err)
	}
	if dayCount != 6 {
		t.Fatalf("day count = %d want 6", dayCount)
	}
	hourCount, err := db.CountStartsForReleaseSince(ctx, rel, hourFrom, hourTo)
	if err != nil {
		t.Fatal(err)
	}
	if hourCount != 2 {
		t.Fatalf("hour count = %d want 2", hourCount)
	}
	hourStarts, err := db.ListStartsForReleaseSince(ctx, rel, hourFrom, hourTo)
	if err != nil {
		t.Fatal(err)
	}
	if len(hourStarts) != 2 {
		t.Fatalf("hour starts = %d want 2", len(hourStarts))
	}
	if hourStarts[0].HostID != "h-30m" || hourStarts[1].HostID != "h-now" {
		t.Fatalf("hour starts order = %v, %v", hourStarts[0].HostID, hourStarts[1].HostID)
	}
}

func TestRecordRetryFailureAndReset(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_retry")
	rel := createPacingRelease(t, db, ctx, `{}`)
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	job1 := uuid.New()
	next := base.Add(15 * time.Minute)

	attempts, err := db.RecordRetryFailure(ctx, "host-a", rel, base, job1, next)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d want 1", attempts)
	}
	r, found, err := db.GetRetryState(ctx, "host-a", rel)
	if err != nil || !found {
		t.Fatalf("retry state: found=%v err=%v", found, err)
	}
	if r.Attempts != 1 {
		t.Fatalf("attempts = %d want 1", r.Attempts)
	}
	if r.LastFailedAt == nil || !r.LastFailedAt.Equal(base) {
		t.Fatalf("lastFailedAt = %v want %v", r.LastFailedAt, base)
	}
	if r.NextEligibleAt == nil || !r.NextEligibleAt.Equal(next) {
		t.Fatalf("nextEligibleAt = %v want %v", r.NextEligibleAt, next)
	}
	if r.LastJobID == nil || *r.LastJobID != job1 {
		t.Fatalf("lastJobID = %v want %v", r.LastJobID, job1)
	}

	job2 := uuid.New()
	attempts, err = db.RecordRetryFailure(ctx, "host-a", rel, base.Add(time.Minute), job2, base.Add(16*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d want 2", attempts)
	}
	r, found, err = db.GetRetryState(ctx, "host-a", rel)
	if err != nil || !found {
		t.Fatalf("retry state after second failure: found=%v err=%v", found, err)
	}
	if r.Attempts != 2 || r.LastJobID == nil || *r.LastJobID != job2 {
		t.Fatalf("retry state after second failure = %+v", r)
	}

	reset, err := db.ResetRetryState(ctx, "host-a", rel)
	if err != nil || !reset {
		t.Fatalf("reset: reset=%v err=%v", reset, err)
	}
	if _, found, err = db.GetRetryState(ctx, "host-a", rel); err != nil || found {
		t.Fatalf("retry state after reset: found=%v err=%v", found, err)
	}
	reset, err = db.ResetRetryState(ctx, "host-a", rel)
	if err != nil || reset {
		t.Fatalf("second reset: reset=%v err=%v", reset, err)
	}
	list, err := db.ListHostRetries(ctx, rel)
	if err != nil || len(list) != 0 {
		t.Fatalf("retries after reset = %v err=%v", list, err)
	}
}

func TestRetryAttemptsReachPacerExhaustion(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_retry_max")
	rel := createPacingRelease(t, db, ctx, `{"retryBackoffSeconds":900,"maxAttempts":5}`)
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	pol := policy.ReleasePolicy{
		CanaryPercent:       100,
		RetryBackoffSeconds: 900,
		MaxAttempts:         5,
	}

	for i := 0; i < 5; i++ {
		at := base.Add(time.Duration(i) * time.Minute)
		attempts, err := db.RecordRetryFailure(ctx, "host-a", rel, at, uuid.New(), at)
		if err != nil {
			t.Fatalf("failure %d: %v", i+1, err)
		}
		if attempts != i+1 {
			t.Fatalf("failure %d attempts = %d want %d", i+1, attempts, i+1)
		}
		r, found, err := db.GetRetryState(ctx, "host-a", rel)
		if err != nil || !found {
			t.Fatalf("retry state %d: found=%v err=%v", i+1, found, err)
		}
		decision := pacing.Decide(pacing.Input{
			Policy:         pol,
			Now:            at,
			Attempts:       r.Attempts,
			LastFailedAt:   r.LastFailedAt,
			NextEligibleAt: r.NextEligibleAt,
		})
		if i < 4 {
			if !decision.Admit {
				t.Fatalf("attempt %d/5 should admit, got %+v", i+1, decision)
			}
			continue
		}
		if decision.Admit || decision.Reason != pacing.ReasonRetryExhausted {
			t.Fatalf("attempt 5/5 should be retry-exhausted, got %+v", decision)
		}
	}
}

func TestHostOverrideUpsertExpiryDelete(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_override")
	rel := createPacingRelease(t, db, ctx, `{}`)
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	expiry := base.Add(time.Hour)

	o := HostOverride{
		HostID:    "host-a",
		ReleaseID: rel,
		Kind:      pacing.OverridePacing,
		Reason:    "maintenance window",
		CreatedBy: "alice",
		ExpiresAt: &expiry,
	}
	if err := db.UpsertHostOverride(ctx, o); err != nil {
		t.Fatal(err)
	}
	got, found, err := db.GetActiveOverride(ctx, "host-a", rel, pacing.OverridePacing, base)
	if err != nil || !found {
		t.Fatalf("active override: found=%v err=%v", found, err)
	}
	if got.Kind != pacing.OverridePacing || got.Reason != "maintenance window" || got.CreatedBy != "alice" {
		t.Fatalf("override = %+v", got)
	}
	if got.CreatedAt.IsZero() {
		t.Fatal("createdAt must be stamped")
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expiry) {
		t.Fatalf("expiresAt = %v want %v", got.ExpiresAt, expiry)
	}

	// kind="" is the any-active lookup admission uses for the pacer.
	if _, found, err = db.GetActiveOverride(ctx, "host-a", rel, "", base); err != nil || !found {
		t.Fatalf("any-kind override: found=%v err=%v", found, err)
	}

	// Re-storing the same kind replaces reason/expiry/creator.
	newExpiry := base.Add(2 * time.Hour)
	o.Reason = "extended"
	o.CreatedBy = "bob"
	o.ExpiresAt = &newExpiry
	if err := db.UpsertHostOverride(ctx, o); err != nil {
		t.Fatal(err)
	}
	got, found, err = db.GetActiveOverride(ctx, "host-a", rel, pacing.OverridePacing, base)
	if err != nil || !found {
		t.Fatalf("updated override: found=%v err=%v", found, err)
	}
	if got.Reason != "extended" || got.CreatedBy != "bob" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(newExpiry) {
		t.Fatalf("updated override = %+v", got)
	}

	// A second kind coexists for the same host/release.
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host-a", ReleaseID: rel, Kind: pacing.OverrideBackoff,
		Reason: "retry approved", CreatedBy: "carol",
	}); err != nil {
		t.Fatal(err)
	}

	// An expired kind is stored but ignored by admission.
	past := base.Add(-time.Second)
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host-a", ReleaseID: rel, Kind: pacing.OverrideCanary,
		Reason: "old approval", CreatedBy: "dave", ExpiresAt: &past,
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err = db.GetActiveOverride(ctx, "host-a", rel, pacing.OverrideCanary, base); err != nil || found {
		t.Fatalf("expired override: found=%v err=%v", found, err)
	}

	all, err := db.ListHostOverrides(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("all overrides = %d want 3", len(all))
	}
	// Ordered by release_id, kind: backoff, canary, pacing.
	if all[0].Kind != pacing.OverrideBackoff || all[1].Kind != pacing.OverrideCanary || all[2].Kind != pacing.OverridePacing {
		t.Fatalf("override order = %q, %q, %q", all[0].Kind, all[1].Kind, all[2].Kind)
	}

	active, err := db.ListActiveOverridesForRelease(ctx, rel, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 {
		t.Fatalf("active overrides = %d want 2", len(active))
	}
	if active[0].Kind != pacing.OverrideBackoff || active[1].Kind != pacing.OverridePacing {
		t.Fatalf("active override order = %q, %q", active[0].Kind, active[1].Kind)
	}

	deleted, err := db.DeleteHostOverride(ctx, "host-a", rel, pacing.OverridePacing)
	if err != nil || !deleted {
		t.Fatalf("delete: deleted=%v err=%v", deleted, err)
	}
	deleted, err = db.DeleteHostOverride(ctx, "host-a", rel, pacing.OverridePacing)
	if err != nil || deleted {
		t.Fatalf("second delete: deleted=%v err=%v", deleted, err)
	}
}

func TestPacingSnapshot(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_snapshot")
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	nextMidnight := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)

	relBoth := createPacingRelease(t, db, ctx, `{"maxStartsPerDay":2,"maxStartsPerHour":1,"retryBackoffSeconds":900,"maxAttempts":5}`)
	starts := []struct {
		host string
		at   time.Time
	}{
		{"h1", now.Add(-30 * time.Minute)},
		{"h2", now.Add(-10 * time.Minute)},
	}
	for _, s := range starts {
		if _, err := db.RecordRolloutStart(ctx, s.host, relBoth, s.at, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.RecordRetryFailure(ctx, "h3", relBoth, now.Add(-15*time.Minute), uuid.New(), now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordRetryFailure(ctx, "h4", relBoth, now.Add(-20*time.Minute), uuid.New(), now.Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	activeExpiry := now.Add(time.Hour)
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "h5", ReleaseID: relBoth, Kind: pacing.OverridePacing,
		Reason: "approved", CreatedBy: "alice", ExpiresAt: &activeExpiry,
	}); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-time.Hour)
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "h6", ReleaseID: relBoth, Kind: pacing.OverrideBackoff,
		Reason: "old", CreatedBy: "bob", ExpiresAt: &past,
	}); err != nil {
		t.Fatal(err)
	}

	snap, err := db.PacingSnapshot(ctx, relBoth, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ReleaseID != relBoth || !snap.Now.Equal(now) {
		t.Fatalf("snapshot identity = %q/%v", snap.ReleaseID, snap.Now)
	}
	if snap.Policy.MaxStartsPerDay != 2 || snap.Policy.MaxStartsPerHour != 1 ||
		snap.Policy.RetryBackoffSeconds != 900 || snap.Policy.MaxAttempts != 5 {
		t.Fatalf("snapshot policy = %+v", snap.Policy)
	}
	if snap.StartsToday != 2 || snap.StartsThisHour != 2 {
		t.Fatalf("snapshot counts = %d/%d want 2/2", snap.StartsToday, snap.StartsThisHour)
	}
	// Day cap 2 and hour cap 1 are both exhausted. The day resets later than
	// the newest hour start expires, so the later instant wins.
	if snap.NextWindowAt == nil || !snap.NextWindowAt.Equal(nextMidnight) {
		t.Fatalf("nextWindowAt = %v want %v", snap.NextWindowAt, nextMidnight)
	}
	if len(snap.Retries) != 2 || snap.Retries[0].HostID != "h3" || snap.Retries[1].HostID != "h4" {
		t.Fatalf("snapshot retries = %+v", snap.Retries)
	}
	if len(snap.Overrides) != 1 || snap.Overrides[0].HostID != "h5" {
		t.Fatalf("snapshot overrides = %+v", snap.Overrides)
	}

	// Hour-only cap: the next window is the newest start + 1h.
	relHour := createPacingRelease(t, db, ctx, `{"maxStartsPerHour":1,"retryBackoffSeconds":900,"maxAttempts":5}`)
	for _, s := range starts {
		if _, err := db.RecordRolloutStart(ctx, s.host+"-hour", relHour, s.at, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	snap, err = db.PacingSnapshot(ctx, relHour, now)
	if err != nil {
		t.Fatal(err)
	}
	wantHourWindow := now.Add(50 * time.Minute)
	if snap.NextWindowAt == nil || !snap.NextWindowAt.Equal(wantHourWindow) {
		t.Fatalf("hour nextWindowAt = %v want %v", snap.NextWindowAt, wantHourWindow)
	}

	// No caps: no next window and empty raw projections.
	relNone := createPacingRelease(t, db, ctx, `{}`)
	snap, err = db.PacingSnapshot(ctx, relNone, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.StartsToday != 0 || snap.StartsThisHour != 0 || snap.NextWindowAt != nil {
		t.Fatalf("no-cap snapshot = %+v", snap)
	}
	if snap.Retries == nil || snap.Overrides == nil || len(snap.Retries) != 0 || len(snap.Overrides) != 0 {
		t.Fatalf("no-cap raw projections = %+v / %+v", snap.Retries, snap.Overrides)
	}
}

func TestPacingSnapshotMissingRelease(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_snapshot_missing")
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if _, err := db.PacingSnapshot(ctx, uuid.NewString(), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing release error = %v want ErrNotFound", err)
	}
}

func TestPacingSnapshotInvalidStoredPolicy(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_snapshot_bad_policy")
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	badID := uuid.New()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.release (release_id, label, policy_doc, requirement_schema_version, created_by)
		VALUES ($1,$2,$3,2,$4)`,
		badID, "bad-policy", json.RawMessage(`{"maxAttempts":0}`), "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PacingSnapshot(ctx, badID.String(), now); err == nil {
		t.Fatal("invalid stored policy must fail closed")
	}
}

func TestRolloutPacingMigrationIdempotent(t *testing.T) {
	db, ctx := scratchDB(t, "pacing_migration")
	if err := testdb.ApplyMigrationFile(ctx, db.Pool, filepath.Join("..", "..", "migrations"), "019_rollout_pacing.sql"); err != nil {
		t.Fatalf("re-applying 019_rollout_pacing.sql must be idempotent: %v", err)
	}
}
