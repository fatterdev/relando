package store

import (
	"context"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/google/uuid"
)

// TestRolloutPacingValidation exercises the fail-closed argument checks before
// any SQL runs, so it needs no database (and cannot panic on a nil pool).
func TestRolloutPacingValidation(t *testing.T) {
	db := &DB{}
	ctx := context.Background()
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	zero := time.Time{}

	if _, err := db.RecordRolloutStart(ctx, "", "rel", now, uuid.New()); err == nil {
		t.Fatal("empty hostId should fail")
	}
	if _, err := db.RecordRolloutStart(ctx, "host", "", now, uuid.New()); err == nil {
		t.Fatal("empty releaseId should fail")
	}
	if _, err := db.RecordRolloutStart(ctx, "host", "rel", zero, uuid.New()); err == nil {
		t.Fatal("zero startedAt should fail")
	}
	if _, _, err := db.GetRolloutStart(ctx, "", "rel"); err == nil {
		t.Fatal("empty hostId should fail")
	}
	if _, err := db.CountStartsForRelease(ctx, "", now, now); err == nil {
		t.Fatal("empty releaseId should fail")
	}
	if _, err := db.CountStartsForRelease(ctx, "rel", now.Add(time.Second), now); err == nil {
		t.Fatal("from after to should fail")
	}
	if _, err := db.CountStartsForReleaseSince(ctx, "rel", now.Add(time.Second), now); err == nil {
		t.Fatal("after later than to should fail")
	}
	if _, err := db.ListStartsForReleaseSince(ctx, "rel", now, zero); err == nil {
		t.Fatal("zero to should fail")
	}

	if _, err := db.RecordRetryFailure(ctx, "", "rel", now, uuid.Nil, now); err == nil {
		t.Fatal("empty hostId should fail")
	}
	if _, err := db.RecordRetryFailure(ctx, "host", "rel", now, uuid.Nil, now.Add(-time.Second)); err == nil {
		t.Fatal("nextEligibleAt before failedAt should fail")
	}
	if _, err := db.RecordRetryFailure(ctx, "host", "rel", zero, uuid.Nil, now); err == nil {
		t.Fatal("zero failedAt should fail")
	}
	if _, _, err := db.GetRetryState(ctx, "host", ""); err == nil {
		t.Fatal("empty releaseId should fail")
	}
	if _, err := db.ResetRetryState(ctx, "", "rel"); err == nil {
		t.Fatal("empty hostId should fail")
	}
	if _, err := db.ListHostRetries(ctx, ""); err == nil {
		t.Fatal("empty releaseId should fail")
	}

	if err := db.UpsertHostOverride(ctx, HostOverride{}); err == nil {
		t.Fatal("empty override should fail")
	}
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host", ReleaseID: "rel", Kind: "other", Reason: "x", CreatedBy: "alice",
	}); err == nil {
		t.Fatal("invalid kind should fail")
	}
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host", ReleaseID: "rel", Kind: pacing.OverridePacing, CreatedBy: "alice",
	}); err == nil {
		t.Fatal("empty reason should fail")
	}
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host", ReleaseID: "rel", Kind: pacing.OverridePacing, Reason: "x",
	}); err == nil {
		t.Fatal("empty createdBy should fail")
	}
	if err := db.UpsertHostOverride(ctx, HostOverride{
		HostID: "host", ReleaseID: "rel", Kind: pacing.OverridePacing,
		Reason: "x", CreatedBy: "alice", ExpiresAt: &zero,
	}); err == nil {
		t.Fatal("zero expiresAt should fail")
	}
	if _, err := db.DeleteHostOverride(ctx, "host", "rel", "other"); err == nil {
		t.Fatal("invalid kind should fail")
	}
	if _, err := db.ListHostOverrides(ctx, ""); err == nil {
		t.Fatal("empty hostId should fail")
	}
	if _, _, err := db.GetActiveOverride(ctx, "host", "rel", "other", now); err == nil {
		t.Fatal("invalid kind should fail")
	}
	if _, _, err := db.GetActiveOverride(ctx, "host", "rel", "", zero); err == nil {
		t.Fatal("zero now should fail")
	}
	if _, err := db.ListActiveOverridesForRelease(ctx, "", now); err == nil {
		t.Fatal("empty releaseId should fail")
	}
	if _, err := db.ListActiveOverridesForRelease(ctx, "rel", zero); err == nil {
		t.Fatal("zero now should fail")
	}
	if _, err := db.PacingSnapshot(ctx, "", now); err == nil {
		t.Fatal("empty releaseId should fail")
	}
	if _, err := db.PacingSnapshot(ctx, "rel", zero); err == nil {
		t.Fatal("zero now should fail")
	}
}
