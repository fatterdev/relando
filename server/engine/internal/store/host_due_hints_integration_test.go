package store

// Integration tests for the C6c follow-up hint read: one statement answers the
// O3 projection and O7 attention per-request reads, and a missing optional
// telemetry table degrades to Loaded=false instead of failing the per-host
// path.

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/google/uuid"
)

// TestLoadHostDueHints seeds one host with a projection, an attention row, two
// terminal jobs, a non-terminal job and mixed operator intents, then asserts
// the hints are exactly what the individual readers return.
func TestLoadHostDueHints(t *testing.T) {
	db, ctx := scratchDB(t, "host_due_hints")
	hostID := "it-hints-" + uuid.NewString()
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{"sql.shared":51}}`)); err != nil {
		t.Fatal(err)
	}

	// Two terminal jobs: the newer failed one is the hint. The sleep keeps
	// updated_at distinct so the "latest" order is deterministic.
	if err := db.TransitionJob(ctx, hostID, uuid.New(), uuid.New(), "succeeded", nil, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	exitCode := 51
	errMsg := "step failed"
	if err := db.TransitionJobWithDetail(ctx, hostID, uuid.New(), uuid.New(), "failed", &exitCode, false, &errMsg); err != nil {
		t.Fatal(err)
	}
	// A non-terminal job is never the terminal hint.
	if err := db.TransitionJob(ctx, hostID, uuid.New(), uuid.New(), "queued", nil, false); err != nil {
		t.Fatal(err)
	}

	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if _, err := db.RecordHostProjection(ctx, HostProjectionInput{
		HostID: hostID, ReleaseID: "rel-1", State: "failed", Reason: "step failed",
		PlanDigest: "sha256:plan-1", Source: HostProjectionSourceDue, At: at,
	}); err != nil {
		t.Fatal(err)
	}
	attentionAt := time.Now().UTC()
	if _, err := db.PutHostAttention(ctx, HostAttention{HostID: hostID},
		HostAttention{
			HostID: hostID, State: "failed",
			Attention: []string{"host.stale", "host.failed", "host.stale"},
		}, attentionAt); err != nil {
		t.Fatal(err)
	}

	openID := uuid.New()
	completedID := uuid.New()
	otherHostID := "it-hints-other-" + uuid.NewString()
	if _, err := db.InsertOperatorActions(ctx, []OperatorAction{
		{
			ActionID: openID, Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
			SubjectID: hostID, RequestedBy: "it", RequestedAt: at, Status: intent.StatusOpen,
			ExpectedDigest: "sha256:plan-1",
			PayloadDoc:     json.RawMessage(`{"planDigest":"sha256:plan-1"}`),
		},
		{
			ActionID: completedID, Kind: intent.KindJobRetry, SubjectKind: intent.SubjectHost,
			SubjectID: hostID, RequestedBy: "it", RequestedAt: at.Add(time.Minute),
			Status: intent.StatusCompleted, Outcome: intent.OutcomeSucceeded,
		},
		{
			ActionID: uuid.New(), Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
			SubjectID: otherHostID, RequestedBy: "it", RequestedAt: at, Status: intent.StatusOpen,
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	opsID, err := db.CreateOps(ctx, OpsCreate{
		HostID: hostID, ArchiveURI: "s3://it/ops.zip", ArchiveHash: "sha256:ops",
		Entrypoint: "run.ps1", RequestedBy: "it", ParamsDoc: json.RawMessage(`{"a":1}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	hints, err := db.LoadHostDueHints(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if !hints.Loaded {
		t.Fatalf("hints must be loaded on a migrated database")
	}

	// Terminal job: same row as LatestTerminalJob.
	wantTerminal, wantHasTerminal, err := db.LatestTerminalJob(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if !wantHasTerminal {
		t.Fatal("seeded host must have a terminal job")
	}
	if hints.TerminalJob == nil {
		t.Fatal("terminal job hint missing")
	}
	if !reflect.DeepEqual(*hints.TerminalJob, wantTerminal) {
		t.Fatalf("terminal hint = %+v, want %+v", *hints.TerminalJob, wantTerminal)
	}
	if hints.TerminalJob.State != "failed" || hints.TerminalJob.ExitCode == nil || *hints.TerminalJob.ExitCode != exitCode {
		t.Fatalf("terminal hint = %+v, want the failed job", *hints.TerminalJob)
	}

	// Projection: the current row, coalesced exactly as RecordHostProjection
	// reads it.
	if hints.Projection == nil {
		t.Fatal("projection hint missing")
	}
	want := HostProjectionHint{
		State: "failed", ReleaseID: "rel-1", Reason: "step failed",
		PlanDigest: "sha256:plan-1", UpdatedAt: at,
	}
	if hints.Projection.State != want.State || hints.Projection.ReleaseID != want.ReleaseID ||
		hints.Projection.Reason != want.Reason || hints.Projection.PlanDigest != want.PlanDigest {
		t.Fatalf("projection hint = %+v, want %+v", *hints.Projection, want)
	}
	if !hints.Projection.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("projection updatedAt = %v, want %v", hints.Projection.UpdatedAt, want.UpdatedAt)
	}

	// Attention: the persisted row, normalized like GetHostAttention.
	wantAttention, err := db.GetHostAttention(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if hints.Attention == nil {
		t.Fatal("attention hint missing")
	}
	if !reflect.DeepEqual(*hints.Attention, wantAttention) {
		t.Fatalf("attention hint = %+v, want %+v", *hints.Attention, wantAttention)
	}

	// Open actions: only the open host intent, same rows and order as the
	// per-request reader.
	wantActions, err := db.ListOpenOperatorActionsForHost(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantActions) != 1 || wantActions[0].ActionID != openID {
		t.Fatalf("reader actions = %+v, want only the open intent", wantActions)
	}
	// The reader returns the session timezone's timestamps; normalize both
	// sides to the hint's canonical UTC form before comparing.
	for i := range wantActions {
		normalizeHintAction(&wantActions[i])
	}
	if !reflect.DeepEqual(hints.OpenActions, wantActions) {
		t.Fatalf("open action hints = %+v, want %+v", hints.OpenActions, wantActions)
	}

	// Ops jobs: the hint builds the same maps as ListOpsJobs.
	wantOps, err := db.ListOpsJobs(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantOps) != 1 || wantOps[0]["opsId"] != opsID.String() {
		t.Fatalf("reader ops jobs = %+v, want the queued job", wantOps)
	}
	if !reflect.DeepEqual(hints.OpsJobs, wantOps) {
		t.Fatalf("ops job hints = %+v, want %+v", hints.OpsJobs, wantOps)
	}

	// A host with no projection, attention row, terminal job or intent is not an
	// error: Loaded with nil hints.
	emptyHost := "it-hints-empty-" + uuid.NewString()
	if err := db.UpsertHostState(ctx, emptyHost, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	empty, err := db.LoadHostDueHints(ctx, emptyHost)
	if err != nil {
		t.Fatal(err)
	}
	if !empty.Loaded || empty.TerminalJob != nil || empty.Projection != nil || empty.Attention != nil {
		t.Fatalf("empty host hints = %+v, want loaded nils", empty)
	}
	if empty.OpenActions == nil || len(empty.OpenActions) != 0 {
		t.Fatalf("empty host open actions = %v, want a non-nil empty slice", empty.OpenActions)
	}
	if empty.OpsJobs == nil || len(empty.OpsJobs) != 0 {
		t.Fatalf("empty host ops jobs = %v, want a non-nil empty slice", empty.OpsJobs)
	}

	if _, err := db.LoadHostDueHints(ctx, ""); err == nil {
		t.Fatal("empty hostId must fail closed")
	}
}

// The hint statement is additive telemetry: dropping any of the optional tables
// (a rollback before migration 017/018/023) degrades to Loaded=false and no
// error, so /due falls back to the individual readers instead of failing.
func TestLoadHostDueHintsDegradesWithoutOptionalTables(t *testing.T) {
	cases := []struct {
		label  string
		tables []string
	}{
		{label: "host_state_missing", tables: []string{"rm.host_state_current"}},
		{label: "attention_actions_missing", tables: []string{"rm.host_attention", "rm.operator_action"}},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			db, ctx := scratchDB(t, tc.label)
			for _, table := range tc.tables {
				if _, err := db.Pool.Exec(ctx, `DROP TABLE `+table); err != nil {
					t.Fatalf("drop %s: %v", table, err)
				}
			}
			hints, err := db.LoadHostDueHints(ctx, "it-hints-degraded-"+uuid.NewString())
			if err != nil {
				t.Fatalf("a missing optional table must degrade, got %v", err)
			}
			if hints.Loaded {
				t.Fatalf("hints = %+v, want Loaded=false", hints)
			}
		})
	}
}

// The hint read is read-only: loading it twice leaves the projection and
// attention rows untouched.
func TestLoadHostDueHintsPerformsNoWrite(t *testing.T) {
	db, ctx := scratchDB(t, "host_due_hints_readonly")
	hostID := "it-hints-ro-" + uuid.NewString()
	if err := db.UpsertHostState(ctx, hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := db.RecordHostProjection(ctx, HostProjectionInput{
		HostID: hostID, State: "satisfied", Source: HostProjectionSourceDue, At: at,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PutHostAttention(ctx, HostAttention{HostID: hostID},
		HostAttention{HostID: hostID, State: "satisfied", Attention: []string{}}, at); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if _, err := db.LoadHostDueHints(ctx, hostID); err != nil {
			t.Fatal(err)
		}
	}
	var updatedAt time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT updated_at FROM rm.host_state_current WHERE host_id=$1`, hostID).Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	if !updatedAt.Equal(at) {
		t.Fatalf("hint read bumped the projection updated_at: %v -> %v", at, updatedAt)
	}
	var attentionAt time.Time
	if err := db.Pool.QueryRow(ctx,
		`SELECT updated_at FROM rm.host_attention WHERE host_id=$1`, hostID).Scan(&attentionAt); err != nil {
		t.Fatal(err)
	}
	if !attentionAt.Equal(at) {
		t.Fatalf("hint read bumped the attention updated_at: %v -> %v", at, attentionAt)
	}
}

// Guard the optional-table helper's contract: the degradation path is keyed on
// SQLSTATE 42P01, so the store must still surface a real query failure.
func TestLoadHostDueHintsSurfacesRealErrors(t *testing.T) {
	db, ctx := scratchDB(t, "host_due_hints_error")
	// A cancelled context is a real failure, not a missing optional table.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.LoadHostDueHints(cancelled, "it-hints-cancelled"); err == nil {
		t.Fatal("a cancelled context must return an error, not a silent degradation")
	}
}
