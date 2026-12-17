package httpserver

// Integration tests for the consolidated per-host /due read (C6c) and its
// fleet-ops follow-up (one hint statement for the O3/O7 per-request reads).

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// A steady /due does not rewrite the host supply lock: the first call records
// the digest, the second sees it in the per-host read and skips the write.
func TestDueHostLockWriteSuppression(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.lock." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "lock-entry-" + uuid.NewString()
	hostID := "lock-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	_ = getDueDoc(t, srv, hostID)
	first := cacheCounters(srv)["relando_engine_host_lock_writes_total"]
	if first == 0 {
		t.Fatalf("the first /due must record the host supply lock")
	}
	_ = getDueDoc(t, srv, hostID)
	second := cacheCounters(srv)["relando_engine_host_lock_writes_total"]
	if second != first {
		t.Fatalf("a steady /due rewrote the host supply lock (%d -> %d)", first, second)
	}
}

// C6c follow-up: the one-statement hint read supplies exactly the projection
// and attention row the steady /due would have read individually, so a steady
// request returns the same response and moves neither row nor the attention
// write counter.
func TestDueSteadyPathHintSkipsProjectionAndAttentionWrites(t *testing.T) {
	srv := integrationServer(t)
	hostID := "hint-host-" + uuid.NewString()
	entryID := "hint-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	ctx := context.Background()
	opsID, err := srv.DB.CreateOps(ctx, store.OpsCreate{
		HostID: hostID, ArchiveURI: "s3://it/ops.zip", ArchiveHash: "sha256:ops",
		Entrypoint: "run.ps1", RequestedBy: "it", ParamsDoc: json.RawMessage(`{"a":1}`),
	})
	if err != nil {
		t.Fatalf("create ops job: %v", err)
	}
	projectionUpdatedAt := func() time.Time {
		t.Helper()
		var at time.Time
		if err := srv.DB.Pool.QueryRow(ctx,
			`SELECT updated_at FROM rm.host_state_current WHERE host_id=$1`, hostID).Scan(&at); err != nil {
			t.Fatalf("read projection: %v", err)
		}
		return at
	}
	attentionUpdatedAt := func() time.Time {
		t.Helper()
		var at time.Time
		if err := srv.DB.Pool.QueryRow(ctx,
			`SELECT updated_at FROM rm.host_attention WHERE host_id=$1`, hostID).Scan(&at); err != nil {
			t.Fatalf("read attention: %v", err)
		}
		return at
	}

	first := getDueDoc(t, srv, hostID)
	if ids := planEntryIDs(t, first); len(ids) != 1 || ids[0] != entryID {
		t.Fatalf("first /due plan = %v, want [%s]", ids, entryID)
	}
	ops, _ := first["opsJobs"].([]any)
	if len(ops) != 1 {
		t.Fatalf("first /due opsJobs = %v, want the queued job", first["opsJobs"])
	}
	if row, _ := ops[0].(map[string]any); row["opsId"] != opsID.String() {
		t.Fatalf("first /due opsJobs = %v, want opsId %s", ops, opsID)
	}

	// The hint read must see the rows the steady path compares: a projection
	// and an attention row exist, so the projection skip precondition can hold.
	hints, err := srv.DB.LoadHostDueHints(ctx, hostID)
	if err != nil {
		t.Fatalf("load hints: %v", err)
	}
	if !hints.Loaded || hints.Projection == nil || hints.Attention == nil {
		t.Fatalf("hints after the first /due = %+v, want loaded projection and attention", hints)
	}

	projBefore, attentionBefore := projectionUpdatedAt(), attentionUpdatedAt()
	writesBefore := cacheCounters(srv)["relando_engine_host_attention_writes_total"]

	second := getDueDoc(t, srv, hostID)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("a steady /due changed the response:\nfirst:  %v\nsecond: %v", first, second)
	}
	if got := projectionUpdatedAt(); !got.Equal(projBefore) {
		t.Fatalf("a steady /due rewrote the projection: %v -> %v", projBefore, got)
	}
	if got := attentionUpdatedAt(); !got.Equal(attentionBefore) {
		t.Fatalf("a steady /due rewrote the attention row: %v -> %v", attentionBefore, got)
	}
	if got := cacheCounters(srv)["relando_engine_host_attention_writes_total"]; got != writesBefore {
		t.Fatalf("a steady /due wrote the attention row (%d -> %d)", writesBefore, got)
	}

	// A read-only ?release= drill-down never loads the hints (it cannot write):
	// it returns the same plan and leaves both rows untouched.
	releaseID, _ := first["releaseId"].(string)
	if releaseID == "" {
		t.Fatalf("first /due has no releaseId: %v", first)
	}
	rr := authedJSON(t, srv, "GET", "/api/rm/v1/hosts/"+hostID+"/due?release="+releaseID, nil)
	if rr.Code != 200 {
		t.Fatalf("?release= due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var drillDown map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &drillDown); err != nil {
		t.Fatalf("?release= due body: %v", err)
	}
	if ids := planEntryIDs(t, drillDown); len(ids) != 1 || ids[0] != entryID {
		t.Fatalf("?release= plan = %v, want [%s]", ids, entryID)
	}
	if got := projectionUpdatedAt(); !got.Equal(projBefore) {
		t.Fatalf("?release= rewrote the projection: %v -> %v", projBefore, got)
	}
	if got := attentionUpdatedAt(); !got.Equal(attentionBefore) {
		t.Fatalf("?release= rewrote the attention row: %v -> %v", attentionBefore, got)
	}
}
