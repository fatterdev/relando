package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

func operatorActionTestCleanup(t *testing.T, srv *Server, hosts []string, entries []string, releaseID string, extraSubjects []string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		subjects := append([]string{}, hosts...)
		subjects = append(subjects, extraSubjects...)
		if releaseID != "" {
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.release_requires WHERE release_id=$1::uuid`, releaseID)
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.release WHERE release_id=$1::uuid`, releaseID)
		}
		_, _ = srv.DB.Pool.Exec(ctx, `
			DELETE FROM rm.audit_event
			WHERE subject = ANY($1::text[])
			   OR payload->>'hostId' = ANY($1::text[])
			   OR (action = 'operator.action.request' AND payload->'hostIds' ?| $1::text[])
			   OR subject IN (SELECT job_id::text FROM rm.install_job WHERE host_id = ANY($1::text[]))
			   OR subject IN (SELECT ops_id::text FROM rm.ops_job WHERE host_id = ANY($1::text[]))`,
			subjects)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.operator_action WHERE subject_id = ANY($1::text[]) OR batch_id::text = ANY($1::text[])`, subjects)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.install_job WHERE host_id = ANY($1::text[])`, hosts)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.ops_job WHERE host_id = ANY($1::text[])`, hosts)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.host_journal WHERE host_id = ANY($1::text[])`, hosts)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.host WHERE host_id = ANY($1::text[])`, hosts)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, entries)
	})
}

func operatorActionFor(t *testing.T, srv *Server, hostID string, kind intent.Kind) store.OperatorAction {
	t.Helper()
	rows, err := srv.DB.ListHostOperatorActions(context.Background(), hostID, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Kind == kind {
			return row
		}
	}
	t.Fatalf("no %s intent for %s (rows: %+v)", kind, hostID, rows)
	return store.OperatorAction{}
}

func decodeBatchResponse(t *testing.T, raw []byte) batchConfirmResponse {
	t.Helper()
	var out batchConfirmResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("batch response: %v (%s)", err, raw)
	}
	return out
}

func skipReason(res batchConfirmResponse, hostID string) string {
	for _, skip := range res.Skipped {
		if skip.HostID == hostID {
			return skip.Reason
		}
	}
	return ""
}

func TestOperatorActionBatchPreflightAndConfirm(t *testing.T) {
	srv := integrationServer(t)
	ctx := context.Background()
	v0 := int(uuid.New().ID()%100000) + 2100000
	gatedEntry := "o1-gated-" + uuid.NewString()[:8]
	openEntry := "o1-open-" + uuid.NewString()[:8]
	gatedHost := "o1-gated-host-" + uuid.NewString()[:8]
	openHost := "o1-open-host-" + uuid.NewString()[:8]
	noPlanHost := "o1-noplan-host-" + uuid.NewString()[:8]
	missingHost := "o1-missing-host-" + uuid.NewString()[:8]
	hosts := []string{gatedHost, openHost, noPlanHost}
	entries := []string{gatedEntry, openEntry}

	publishTestEntryOffer(t, srv, gatedEntry, v0, "unattended_after_confirm", "always")
	publishTestEntryOffer(t, srv, openEntry, v0+1, "unattended", "always")
	putTestState(t, srv, gatedHost, v0)
	putTestState(t, srv, openHost, v0+1)
	putTestState(t, srv, noPlanHost, v0+50)
	releaseID := openTestRelease(t, srv, entries)
	operatorActionTestCleanup(t, srv, hosts, entries, releaseID, nil)

	dueRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+gatedHost+"/due", nil)
	if dueRR.Code != http.StatusOK {
		t.Fatalf("due: %d %s", dueRR.Code, dueRR.Body.String())
	}
	var due struct {
		PlanDigest       string `json:"planDigest"`
		PlanNeedsConfirm bool   `json:"planNeedsConfirm"`
	}
	_ = json.Unmarshal(dueRR.Body.Bytes(), &due)
	if due.PlanDigest == "" || !due.PlanNeedsConfirm {
		t.Fatalf("gated due = %+v", due)
	}

	// Dry run A: the gated host is confirmable; the ungated host is not-gated;
	// the unmatched host has no plan; the missing host is host-not-found.
	dryA := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds":         []string{gatedHost, openHost, noPlanHost, missingHost},
		"expectedDigests": map[string]string{gatedHost: due.PlanDigest},
		"dryRun":          true,
	})
	if dryA.Code != http.StatusOK {
		t.Fatalf("dry run A: %d %s", dryA.Code, dryA.Body.String())
	}
	previewA := decodeBatchResponse(t, dryA.Body.Bytes())
	if len(previewA.Confirmable) != 1 || previewA.Confirmable[0].HostID != gatedHost ||
		previewA.Confirmable[0].PlanDigest != due.PlanDigest {
		t.Fatalf("dry run A confirmable = %+v", previewA.Confirmable)
	}
	if got := skipReason(previewA, openHost); got != string(intent.SkipNotGated) {
		t.Fatalf("open host skip = %q", got)
	}
	if got := skipReason(previewA, noPlanHost); got != string(intent.SkipNoPlan) {
		t.Fatalf("no-plan host skip = %q", got)
	}
	if got := skipReason(previewA, missingHost); got != string(intent.SkipHostNotFound) {
		t.Fatalf("missing host skip = %q", got)
	}
	if previewA.BatchID == "" || previewA.DryRun != true {
		t.Fatalf("dry run response = %+v", previewA)
	}

	// Dry run B: a stale expected digest is a plan-changed skip, never a 409.
	dryB := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds":         []string{gatedHost},
		"expectedDigests": map[string]string{gatedHost: "sha256:stale"},
		"dryRun":          true,
	})
	if dryB.Code != http.StatusOK {
		t.Fatalf("dry run B: %d %s", dryB.Code, dryB.Body.String())
	}
	previewB := decodeBatchResponse(t, dryB.Body.Bytes())
	if len(previewB.Confirmable) != 0 || skipReason(previewB, gatedHost) != string(intent.SkipPlanChanged) {
		t.Fatalf("dry run B = %+v", previewB)
	}
	if previewB.Skipped[0].CurrentDigest != due.PlanDigest {
		t.Fatalf("plan-changed current digest = %+v", previewB.Skipped[0])
	}

	// The /due call above is a normal (side-effecting) path: it writes the
	// host/release supply locks. Record the baseline so the dry-run assertion
	// proves it adds no write, rather than requiring an empty lock table.
	var baseHostLocks, baseReleaseLocks int
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.host_supply_lock WHERE host_id = ANY($1::text[])`, hosts).Scan(&baseHostLocks); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.release_supply_lock WHERE release_id=$1::uuid`, releaseID).Scan(&baseReleaseLocks); err != nil {
		t.Fatal(err)
	}

	// A dry run writes nothing: no intent, no receipt, no plan confirmation,
	// no new host/release supply lock.
	var intents, confirms, hostLocks, releaseLocks int
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.operator_action WHERE subject_id = ANY($1::text[])`, hosts).Scan(&intents); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.host_plan_confirm WHERE host_id=$1`, gatedHost).Scan(&confirms); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.host_supply_lock WHERE host_id = ANY($1::text[])`, hosts).Scan(&hostLocks); err != nil {
		t.Fatal(err)
	}
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.release_supply_lock WHERE release_id=$1::uuid`, releaseID).Scan(&releaseLocks); err != nil {
		t.Fatal(err)
	}
	if intents != 0 || confirms != 0 || hostLocks != baseHostLocks || releaseLocks != baseReleaseLocks {
		t.Fatalf("dry run wrote intents=%d confirms=%d hostLocks=%d (base %d) releaseLocks=%d (base %d)",
			intents, confirms, hostLocks, baseHostLocks, releaseLocks, baseReleaseLocks)
	}

	// Real batch with an idempotency key.
	key := "o1-idem-" + uuid.NewString()
	body := map[string]any{
		"hostIds":         []string{gatedHost, openHost, noPlanHost, missingHost},
		"expectedDigests": map[string]string{gatedHost: due.PlanDigest},
		"idempotencyKey":  key,
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", body)
	if rr.Code != http.StatusOK {
		t.Fatalf("batch confirm: %d %s", rr.Code, rr.Body.String())
	}
	confirmed := decodeBatchResponse(t, rr.Body.Bytes())
	if confirmed.BatchID == "" || len(confirmed.ConfirmedHosts) != 1 ||
		confirmed.ConfirmedHosts[0] != gatedHost || confirmed.JobsQueued < 1 {
		t.Fatalf("batch confirm = %+v", confirmed)
	}
	if skipReason(confirmed, openHost) != string(intent.SkipNotGated) ||
		skipReason(confirmed, noPlanHost) != string(intent.SkipNoPlan) ||
		skipReason(confirmed, missingHost) != string(intent.SkipHostNotFound) {
		t.Fatalf("batch skips = %+v", confirmed.Skipped)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.audit_event WHERE subject=$1`, confirmed.BatchID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.operator_action WHERE batch_id=$1::uuid OR subject_id=$1`, confirmed.BatchID)
	})

	action := operatorActionFor(t, srv, gatedHost, intent.KindPlanConfirm)
	if action.Status != intent.StatusAcknowledged || action.Outcome != intent.OutcomeQueued ||
		action.BatchID == nil || action.BatchID.String() != confirmed.BatchID ||
		action.ExpectedDigest != due.PlanDigest || action.RequestedBy != "lab:admin" {
		t.Fatalf("plan.confirm intent = %+v", action)
	}
	var auditRequests int
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.audit_event WHERE action='operator.action.request' AND subject=$1`,
		confirmed.BatchID).Scan(&auditRequests); err != nil {
		t.Fatal(err)
	}
	if auditRequests != 1 {
		t.Fatalf("batch request audit events = %d, want 1", auditRequests)
	}

	// Same key + same request hash returns the stored response and writes
	// nothing new.
	repeat := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", body)
	if repeat.Code != http.StatusOK {
		t.Fatalf("idempotent repeat: %d %s", repeat.Code, repeat.Body.String())
	}
	replayed := decodeBatchResponse(t, repeat.Body.Bytes())
	if !replayed.IdempotentReplay || replayed.BatchID != confirmed.BatchID ||
		len(replayed.ConfirmedHosts) != 1 || replayed.ConfirmedHosts[0] != gatedHost {
		t.Fatalf("idempotent repeat = %+v", replayed)
	}
	var intentCount int
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.operator_action WHERE batch_id=$1::uuid`, confirmed.BatchID).Scan(&intentCount); err != nil {
		t.Fatal(err)
	}
	if intentCount != 2 { // one host intent + one terminal batch receipt
		t.Fatalf("intent rows for batch = %d, want 2", intentCount)
	}

	// Same key + different request hash is a 409.
	different := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds":        []string{gatedHost},
		"idempotencyKey": key,
	})
	if different.Code != http.StatusConflict {
		t.Fatalf("different idempotency body: code=%d body=%s", different.Code, different.Body.String())
	}

	// A repeat without the key is explicit: already-confirmed, never a
	// silent re-queue (O1.5).
	repeatNoKey := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds": []string{gatedHost, openHost},
	})
	if repeatNoKey.Code != http.StatusOK {
		t.Fatalf("repeat no key: %d %s", repeatNoKey.Code, repeatNoKey.Body.String())
	}
	noKey := decodeBatchResponse(t, repeatNoKey.Body.Bytes())
	if len(noKey.ConfirmedHosts) != 0 || skipReason(noKey, gatedHost) != string(intent.SkipAlreadyConfirmed) {
		t.Fatalf("repeat no key = %+v", noKey)
	}

	// Single-host P14 mismatch is still a 409 (the batch path is the one that
	// degrades to a skip).
	mismatch := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+gatedHost+"/plan/confirm", map[string]any{
		"planDigest": "sha256:stale",
	})
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("single-host digest mismatch: code=%d body=%s", mismatch.Code, mismatch.Body.String())
	}

	// Batch cap.
	tooMany := make([]string, 0, operatorActionBatchCap+1)
	for i := 0; i < operatorActionBatchCap+1; i++ {
		tooMany = append(tooMany, fmt.Sprintf("cap-host-%d", i))
	}
	capped := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{"hostIds": tooMany})
	if capped.Code != http.StatusBadRequest {
		t.Fatalf("batch cap: code=%d body=%s", capped.Code, capped.Body.String())
	}
}

func TestOperatorActionJobAndOpsCompletion(t *testing.T) {
	srv := integrationServer(t)
	ctx := context.Background()
	v0 := int(uuid.New().ID()%100000) + 2200000
	entryID := "o1-complete-" + uuid.NewString()[:8]
	hostID := "o1-complete-host-" + uuid.NewString()[:8]
	opsHost := "o1-ops-host-" + uuid.NewString()[:8]
	hosts := []string{hostID, opsHost}
	entries := []string{entryID}

	publishTestEntryOffer(t, srv, entryID, v0, "unattended_after_confirm", "always")
	putTestState(t, srv, hostID, v0)
	putTestState(t, srv, opsHost, v0)
	releaseID := openTestRelease(t, srv, entries)
	operatorActionTestCleanup(t, srv, hosts, entries, releaseID, nil)

	dueRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if dueRR.Code != http.StatusOK {
		t.Fatalf("due: %d %s", dueRR.Code, dueRR.Body.String())
	}
	var due struct {
		PlanDigest string `json:"planDigest"`
	}
	_ = json.Unmarshal(dueRR.Body.Bytes(), &due)
	if due.PlanDigest == "" {
		t.Fatal("gated host has no plan digest")
	}

	confirmRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/plan/confirm", map[string]any{
		"planDigest": due.PlanDigest,
	})
	if confirmRR.Code != http.StatusOK {
		t.Fatalf("single confirm: %d %s", confirmRR.Code, confirmRR.Body.String())
	}
	var confirmBody struct {
		ActionID string `json:"actionId"`
	}
	_ = json.Unmarshal(confirmRR.Body.Bytes(), &confirmBody)
	if confirmBody.ActionID == "" {
		t.Fatalf("single confirm did not return actionId: %s", confirmRR.Body.String())
	}
	actionID, _ := uuid.Parse(confirmBody.ActionID)
	action, err := srv.DB.GetOperatorAction(ctx, actionID)
	if err != nil || action.Status != intent.StatusAcknowledged || action.Outcome != intent.OutcomeQueued {
		t.Fatalf("confirmed intent = %+v err=%v", action, err)
	}

	var jobID uuid.UUID
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT job_id FROM rm.install_job WHERE host_id=$1 AND state='queued' ORDER BY updated_at LIMIT 1`, hostID).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	transition := func(jobID uuid.UUID, toState string) {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodPost,
			fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", hostID, jobID), map[string]any{
				"toState": toState, "transitionId": uuid.NewString(), "exitCode": 0,
			})
		if rr.Code != http.StatusOK {
			t.Fatalf("transition %s: %d %s", toState, rr.Code, rr.Body.String())
		}
	}
	transition(jobID, "succeeded")
	completed, err := srv.DB.GetOperatorAction(ctx, actionID)
	if err != nil || completed.Status != intent.StatusCompleted || completed.Outcome != intent.OutcomeSucceeded || completed.CompletedAt == nil {
		t.Fatalf("completed plan.confirm = %+v err=%v", completed, err)
	}
	var completeAudits int
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.audit_event WHERE action='operator.action.complete' AND subject=$1`, hostID).Scan(&completeAudits); err != nil {
		t.Fatal(err)
	}
	if completeAudits == 0 {
		t.Fatal("no operator.action.complete audit event for the host")
	}

	// Cancel and retry intents on the ops host's confirmed job.
	opsDue := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+opsHost+"/due", nil)
	var opsDueBody struct {
		PlanDigest string `json:"planDigest"`
	}
	_ = json.Unmarshal(opsDue.Body.Bytes(), &opsDueBody)
	if opsDueBody.PlanDigest == "" {
		t.Fatal("ops host has no plan digest")
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+opsHost+"/plan/confirm", map[string]any{
		"planDigest": opsDueBody.PlanDigest,
	}); rr.Code != http.StatusOK {
		t.Fatalf("ops host confirm: %d %s", rr.Code, rr.Body.String())
	}
	var opsJobID uuid.UUID
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT job_id FROM rm.install_job WHERE host_id=$1 AND state='queued' ORDER BY updated_at LIMIT 1`, opsHost).Scan(&opsJobID); err != nil {
		t.Fatal(err)
	}
	cancelRR := authedJSON(t, srv, http.MethodPost,
		fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", opsHost, opsJobID), map[string]any{
			"toState": "cancelled", "transitionId": uuid.NewString(),
		})
	if cancelRR.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", cancelRR.Code, cancelRR.Body.String())
	}
	cancelIntent := operatorActionFor(t, srv, opsHost, intent.KindJobCancel)
	if cancelIntent.Status != intent.StatusCompleted || cancelIntent.Outcome != intent.OutcomeCancelled {
		t.Fatalf("cancel intent = %+v", cancelIntent)
	}

	retryRR := authedJSON(t, srv, http.MethodPost,
		fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", opsHost, opsJobID), map[string]any{
			"toState": "queued", "transitionId": uuid.NewString(),
		})
	if retryRR.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", retryRR.Code, retryRR.Body.String())
	}
	retryIntent := operatorActionFor(t, srv, opsHost, intent.KindJobRetry)
	if retryIntent.Status != intent.StatusAcknowledged || retryIntent.Outcome != intent.OutcomeQueued {
		t.Fatalf("retry intent = %+v", retryIntent)
	}
	retryDone := authedJSON(t, srv, http.MethodPost,
		fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", opsHost, opsJobID), map[string]any{
			"toState": "succeeded", "transitionId": uuid.NewString(), "exitCode": 0,
		})
	if retryDone.Code != http.StatusOK {
		t.Fatalf("retry complete: %d %s", retryDone.Code, retryDone.Body.String())
	}
	retryIntent = operatorActionFor(t, srv, opsHost, intent.KindJobRetry)
	if retryIntent.Status != intent.StatusCompleted || retryIntent.Outcome != intent.OutcomeSucceeded {
		t.Fatalf("retry completion = %+v", retryIntent)
	}

	// Ops dispatch: publish a manifest executor and create an OpsJob through
	// the HTTP path; the terminal transition completes the intent.
	execID := "exec.it.ops." + uuid.NewString()[:8]
	hash := uploadTestArtifact(t, srv, []byte(`{"id":"`+execID+`","rev":1,"steps":[]}`), "executor")
	execRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": execID, "rev": 1, "contentHash": hash, "format": "manifest",
	})
	if execRR.Code != http.StatusCreated {
		t.Fatalf("publish executor: %d %s", execRR.Code, execRR.Body.String())
	}
	opsRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops", map[string]any{
		"hostId": opsHost, "executorRef": map[string]any{"id": execID, "rev": 1},
	})
	if opsRR.Code != http.StatusCreated {
		t.Fatalf("create ops: %d %s", opsRR.Code, opsRR.Body.String())
	}
	var opsBody struct {
		OpsID    string `json:"opsId"`
		ActionID string `json:"actionId"`
	}
	_ = json.Unmarshal(opsRR.Body.Bytes(), &opsBody)
	if opsBody.ActionID == "" {
		t.Fatalf("create ops did not return actionId: %s", opsRR.Body.String())
	}
	opsActionID, _ := uuid.Parse(opsBody.ActionID)
	opsAction, err := srv.DB.GetOperatorAction(ctx, opsActionID)
	if err != nil || opsAction.Status != intent.StatusAcknowledged || opsAction.Outcome != intent.OutcomeQueued {
		t.Fatalf("ops dispatch intent = %+v err=%v", opsAction, err)
	}
	opsTransition := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops/"+opsBody.OpsID+"/transition", map[string]any{
		"toState": "succeeded", "evidenceUri": "evidence://o1",
	})
	if opsTransition.Code != http.StatusOK {
		t.Fatalf("ops transition: %d %s", opsTransition.Code, opsTransition.Body.String())
	}
	opsAction, err = srv.DB.GetOperatorAction(ctx, opsActionID)
	if err != nil || opsAction.Status != intent.StatusCompleted || opsAction.Outcome != intent.OutcomeSucceeded {
		t.Fatalf("ops dispatch completion = %+v err=%v", opsAction, err)
	}
	t.Cleanup(func() {
		_, _ = srv.DB.Pool.Exec(context.Background(), `DELETE FROM rm.executor_asset WHERE executor_id=$1`, execID)
	})
}

// TestOperatorActionSweeper is a DB-level unit for the server sweeper: an
// expired open intent is closed with the metric path and no audit event.
func TestOperatorActionSweeper(t *testing.T) {
	srv := integrationServer(t)
	ctx := context.Background()
	hostID := "o1-sweep-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 0)
	operatorActionTestCleanup(t, srv, []string{hostID}, nil, "", nil)

	past := time.Now().UTC().Add(-time.Hour)
	actionID := uuid.New()
	if _, err := srv.DB.InsertOperatorActions(ctx, []store.OperatorAction{{
		ActionID: actionID, Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
		SubjectID: hostID, RequestedBy: "alice", RequestedAt: past, ExpiresAt: &past,
		Status: intent.StatusOpen,
	}}, nil); err != nil {
		t.Fatal(err)
	}
	n, err := srv.SweepOperatorActions(ctx)
	if err != nil || n != 1 {
		t.Fatalf("sweep = %d err=%v", n, err)
	}
	action, err := srv.DB.GetOperatorAction(ctx, actionID)
	if err != nil || action.Status != intent.StatusExpired || action.Outcome != intent.OutcomeExpired {
		t.Fatalf("swept action = %+v err=%v", action, err)
	}
	var audits int
	if err := srv.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.audit_event WHERE subject=$1`, hostID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 0 {
		t.Fatalf("sweeper wrote %d audit events, want 0", audits)
	}
}
