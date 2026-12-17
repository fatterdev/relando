package httpserver

// O1.6 opt-in load harness: 500-host batch dry-run and confirm. It is skipped
// by default because it seeds 500 hosts and takes tens of seconds; run it with
//
//	$env:O1_LOAD="1"; $env:DATABASE_URL="postgres://.../relando_it?sslmode=disable"
//	go test ./server/engine/internal/httpserver -run TestOperatorActionBatchLoad -v
//
// The test measures the request latency, the intent rows, and the audit
// volume. It does not assert a wall-clock budget (O1 has no pre-registered
// numeric budget); the numbers are the evidence.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOperatorActionBatchLoad(t *testing.T) {
	if os.Getenv("O1_LOAD") != "1" {
		t.Skip("O1_LOAD unset; skipping the 500-host batch-confirm load harness")
	}
	srv := integrationServer(t)
	ctx := context.Background()
	v0 := int(uuid.New().ID()%100000) + 2300000
	entryID := "o1-load-entry-" + uuid.NewString()[:8]
	publishTestEntryOffer(t, srv, entryID, v0, "unattended_after_confirm", "always")
	releaseID := openTestRelease(t, srv, []string{entryID})

	const hostCount = 500
	hosts := make([]string, 0, hostCount)
	stateDoc := fmt.Sprintf(`{"dimensions":{"sql.shared":%d}}`, v0)
	tx, err := srv.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < hostCount; i++ {
		hostID := fmt.Sprintf("o1-load-%03d-%s", i, uuid.NewString()[:8])
		hosts = append(hosts, hostID)
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.host (host_id, last_seen_at, state_doc) VALUES ($1, now(), $2)`,
			hostID, stateDoc); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	operatorActionTestCleanup(t, srv, hosts, []string{entryID}, releaseID, nil)
	srv.invalidateFleetCache()

	// Dry-run three times: the p95 of three samples is the slowest sample.
	dryRuns := make([]time.Duration, 0, 3)
	for i := 0; i < 3; i++ {
		start := time.Now()
		rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
			"hostIds": hosts, "dryRun": true,
		})
		elapsed := time.Since(start)
		if rr.Code != http.StatusOK {
			t.Fatalf("dry run %d: %d %s", i, rr.Code, rr.Body.String())
		}
		var out batchConfirmResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Confirmable) != hostCount || len(out.Skipped) != 0 {
			t.Fatalf("dry run %d: confirmable=%d skipped=%d", i, len(out.Confirmable), len(out.Skipped))
		}
		dryRuns = append(dryRuns, elapsed)
	}
	sort.Slice(dryRuns, func(i, j int) bool { return dryRuns[i] < dryRuns[j] })

	start := time.Now()
	confirmRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds": hosts,
	})
	confirmElapsed := time.Since(start)
	if confirmRR.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", confirmRR.Code, confirmRR.Body.String())
	}
	var confirm batchConfirmResponse
	if err := json.Unmarshal(confirmRR.Body.Bytes(), &confirm); err != nil {
		t.Fatal(err)
	}
	if len(confirm.ConfirmedHosts) != hostCount || confirm.JobsQueued != hostCount || len(confirm.Skipped) != 0 {
		t.Fatalf("confirm: confirmed=%d jobs=%d skipped=%d", len(confirm.ConfirmedHosts), confirm.JobsQueued, len(confirm.Skipped))
	}

	start = time.Now()
	repeatRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds": hosts,
	})
	repeatElapsed := time.Since(start)
	if repeatRR.Code != http.StatusOK {
		t.Fatalf("repeat: %d %s", repeatRR.Code, repeatRR.Body.String())
	}
	var repeat batchConfirmResponse
	if err := json.Unmarshal(repeatRR.Body.Bytes(), &repeat); err != nil {
		t.Fatal(err)
	}
	if len(repeat.ConfirmedHosts) != 0 || len(repeat.Skipped) != hostCount {
		t.Fatalf("repeat: confirmed=%d skipped=%d", len(repeat.ConfirmedHosts), len(repeat.Skipped))
	}

	var intents, requestAudits, planAudits, jobs int
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.operator_action WHERE subject_id = ANY($1::text[])`, hosts).Scan(&intents); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.audit_event WHERE action='operator.action.request' AND subject=$1`, confirm.BatchID).Scan(&requestAudits); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.audit_event WHERE action='plan.confirm' AND subject = ANY($1::text[])`, hosts).Scan(&planAudits); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.install_job WHERE host_id = ANY($1::text[])`, hosts).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if intents != hostCount || requestAudits != 1 || planAudits != hostCount || jobs != hostCount {
		t.Fatalf("rows: intents=%d requestAudits=%d planAudits=%d jobs=%d", intents, requestAudits, planAudits, jobs)
	}
	t.Logf("O1.6 500 hosts: dry-run p95=%s (samples %v), confirm=%s, repeat(already-confirmed)=%s; intents=%d requestAudits=%d planAudits=%d jobs=%d",
		dryRuns[len(dryRuns)-1], dryRuns, confirmElapsed, repeatElapsed, intents, requestAudits, planAudits, jobs)
}
