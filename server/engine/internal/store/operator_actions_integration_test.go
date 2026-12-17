package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/google/uuid"
)

func operatorActionTestHost(t *testing.T, db *DB) string {
	t.Helper()
	hostID := "it-operator-" + uuid.NewString()
	if err := db.UpsertHostState(context.Background(), hostID, json.RawMessage(`{"dimensions":{}}`)); err != nil {
		t.Fatal(err)
	}
	return hostID
}

func operatorAuditCount(t *testing.T, db *DB, subject string) int {
	t.Helper()
	var count int
	if err := db.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM rm.audit_event WHERE subject=$1`, subject).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestOperatorActionInsertListTransitionAndExpiry(t *testing.T) {
	db, ctx := scratchDB(t, "operator_actions")
	host1 := operatorActionTestHost(t, db)
	host2 := operatorActionTestHost(t, db)
	batchID := uuid.New()
	now := time.Now().UTC()

	actions := []OperatorAction{
		{
			ActionID: uuid.New(), Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
			SubjectID: host1, BatchID: &batchID, RequestedBy: "alice", RequestedAt: now,
			ExpectedDigest: "sha256:plan1", Status: intent.StatusOpen,
			PayloadDoc: json.RawMessage(`{"planDigest":"sha256:plan1","releaseId":"rel1"}`),
		},
		{
			ActionID: uuid.New(), Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
			SubjectID: host2, BatchID: &batchID, RequestedBy: "alice", RequestedAt: now,
			ExpectedDigest: "sha256:plan2", Status: intent.StatusOpen,
		},
	}
	inserted, err := db.InsertOperatorActions(ctx, actions, &AuditRecord{
		Actor: "alice", Action: "operator.action.request", Subject: batchID.String(),
		Payload: map[string]any{"batchId": batchID.String(), "hostCount": 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inserted) != 2 {
		t.Fatalf("inserted = %v", inserted)
	}
	if got := operatorAuditCount(t, db, batchID.String()); got != 1 {
		t.Fatalf("batch request audit events = %d, want 1", got)
	}

	// A second open plan.confirm for the same host is skipped by the partial
	// unique index, not an error: the caller turns it into `conflict`.
	duplicateID := uuid.New()
	inserted, err = db.InsertOperatorActions(ctx, []OperatorAction{{
		ActionID: duplicateID, Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost,
		SubjectID: host1, RequestedBy: "bob", Status: intent.StatusOpen,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(inserted) != 0 {
		t.Fatalf("duplicate open intent inserted: %v", inserted)
	}

	list, err := db.ListOperatorActions(ctx, OperatorActionFilter{Status: intent.StatusOpen, HostID: host1})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].SubjectID != host1 {
		t.Fatalf("list = %+v", list)
	}
	byRelease, err := db.ListOperatorActions(ctx, OperatorActionFilter{ReleaseID: "rel1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byRelease) != 1 || byRelease[0].SubjectID != host1 {
		t.Fatalf("release filter = %+v", byRelease)
	}

	got, err := db.GetOperatorAction(ctx, actions[0].ActionID)
	if err != nil || got.ActionID != actions[0].ActionID {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	if _, err := db.GetOperatorAction(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing get err = %v", err)
	}

	// open -> completed is illegal (must ack first).
	if _, err := db.TransitionOperatorAction(ctx, actions[0].ActionID, intent.StatusCompleted, intent.OutcomeSucceeded, "", nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("open -> completed err = %v, want ErrConflict", err)
	}
	acked, err := db.TransitionOperatorAction(ctx, actions[0].ActionID, intent.StatusAcknowledged, "", "", json.RawMessage(`{"jobsQueued":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if acked.Status != intent.StatusAcknowledged || acked.AckAt == nil || acked.Outcome != intent.OutcomeQueued {
		t.Fatalf("acked = %+v", acked)
	}
	// Idempotent same-status transition.
	again, err := db.TransitionOperatorAction(ctx, actions[0].ActionID, intent.StatusAcknowledged, "", "", nil, nil)
	if err != nil || again.Status != intent.StatusAcknowledged {
		t.Fatalf("idempotent ack = %+v err=%v", again, err)
	}
	completed, err := db.TransitionOperatorAction(ctx, actions[0].ActionID, intent.StatusCompleted, intent.OutcomeSucceeded, "", nil, &AuditRecord{
		Actor: "system:engine", Action: "operator.action.complete", Subject: host1,
		Payload: map[string]any{"actionId": actions[0].ActionID.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if completed.Status != intent.StatusCompleted || completed.CompletedAt == nil {
		t.Fatalf("completed = %+v", completed)
	}
	if got := operatorAuditCount(t, db, host1); got != 1 {
		t.Fatalf("host terminal audit events = %d, want 1", got)
	}

	// Expiry is a bulk terminal transition with no audit event.
	past := now.Add(-time.Minute)
	expiringID := uuid.New()
	if _, err := db.InsertOperatorActions(ctx, []OperatorAction{{
		ActionID: expiringID, Kind: intent.KindJobCancel, SubjectKind: intent.SubjectHost,
		SubjectID: host2, RequestedBy: "alice", RequestedAt: past, ExpiresAt: &past,
		Status: intent.StatusOpen,
	}}, nil); err != nil {
		t.Fatal(err)
	}
	n, err := db.ExpireOperatorActions(ctx, now, 100)
	if err != nil || n != 1 {
		t.Fatalf("expire = %d err=%v", n, err)
	}
	expired, err := db.GetOperatorAction(ctx, expiringID)
	if err != nil || expired.Status != intent.StatusExpired || expired.Outcome != intent.OutcomeExpired {
		t.Fatalf("expired = %+v err=%v", expired, err)
	}
	if got := operatorAuditCount(t, db, host2); got != 0 {
		t.Fatalf("expiry wrote %d audit events, want 0", got)
	}
	if n, err := db.ExpireOperatorActions(ctx, now, 100); err != nil || n != 0 {
		t.Fatalf("second expire = %d err=%v", n, err)
	}
}

func TestOperatorActionReceiptIdempotency(t *testing.T) {
	db, ctx := scratchDB(t, "operator_receipt")
	now := time.Now().UTC()
	key := "idem-" + uuid.NewString()
	batchID := uuid.New()
	receipt := OperatorAction{
		ActionID: uuid.New(), Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectBatch,
		SubjectID: batchID.String(), BatchID: &batchID, RequestedBy: "alice",
		RequestedAt: now, Status: intent.StatusCompleted, CompletedAt: &now,
		Outcome: intent.OutcomeQueued, IdempotencyKey: key, RequestHash: "sha256:request",
		ResultDoc: json.RawMessage(`{"batchId":"` + batchID.String() + `","confirmedHosts":["h1"],"jobsQueued":2}`),
	}
	inserted, err := db.InsertOperatorActionReceipt(ctx, receipt, nil)
	if err != nil || !inserted {
		t.Fatalf("receipt insert = %v err=%v", inserted, err)
	}
	again, err := db.InsertOperatorActionReceipt(ctx, receipt, nil)
	if err != nil || again {
		t.Fatalf("duplicate receipt = %v err=%v", again, err)
	}
	loaded, err := db.GetOperatorActionByKey(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RequestHash != "sha256:request" || loaded.Status != intent.StatusCompleted {
		t.Fatalf("loaded receipt = %+v", loaded)
	}
	if _, err := db.GetOperatorActionByKey(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing key err = %v", err)
	}
}

func TestOperatorActionCompletionHooks(t *testing.T) {
	db, ctx := scratchDB(t, "operator_completion")
	hostID := operatorActionTestHost(t, db)
	now := time.Now().UTC()

	insertAcked := func(kind intent.Kind, result map[string]any) uuid.UUID {
		t.Helper()
		id := uuid.New()
		doc, _, err := intent.BuildDoc(result)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.InsertOperatorActions(ctx, []OperatorAction{{
			ActionID: id, Kind: kind, SubjectKind: intent.SubjectHost, SubjectID: hostID,
			RequestedBy: "alice", RequestedAt: now, Status: intent.StatusOpen,
			ExpectedDigest: "sha256:plan1", PayloadDoc: json.RawMessage(`{}`),
		}}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := db.TransitionOperatorAction(ctx, id, intent.StatusAcknowledged, "", "", doc, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}

	planAction := insertAcked(intent.KindPlanConfirm, map[string]any{"jobsQueued": 1, "planDigest": "sha256:plan1"})
	jobID := uuid.New()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.install_job (job_id, host_id, entry_id, rev, state, plan_digest)
		VALUES ($1,$2,'entry.a',0,'queued','sha256:plan1')`, jobID, hostID); err != nil {
		t.Fatal(err)
	}
	if n, err := db.CompletePlanConfirmIntentsForHost(ctx, hostID); err != nil || n != 0 {
		t.Fatalf("queued completion = %d err=%v, want 0", n, err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE rm.install_job SET state='succeeded' WHERE job_id=$1`, jobID); err != nil {
		t.Fatal(err)
	}
	if n, err := db.CompletePlanConfirmIntentsForHost(ctx, hostID); err != nil || n != 1 {
		t.Fatalf("terminal completion = %d err=%v, want 1", n, err)
	}
	done, err := db.GetOperatorAction(ctx, planAction)
	if err != nil || done.Status != intent.StatusCompleted || done.Outcome != intent.OutcomeSucceeded {
		t.Fatalf("plan intent = %+v err=%v", done, err)
	}

	retryAction := insertAcked(intent.KindJobRetry, map[string]any{"jobId": jobID.String(), "toState": "queued"})
	if n, err := db.CompleteJobRetryIntentsForJob(ctx, hostID, jobID, "failed"); err != nil || n != 1 {
		t.Fatalf("retry completion = %d err=%v", n, err)
	}
	retryDone, err := db.GetOperatorAction(ctx, retryAction)
	if err != nil || retryDone.Status != intent.StatusFailed || retryDone.Outcome != intent.OutcomeFailed {
		t.Fatalf("retry intent = %+v err=%v", retryDone, err)
	}

	opsID := uuid.New()
	opsAction := insertAcked(intent.KindOpsDispatch, map[string]any{"opsId": opsID.String()})
	if n, err := db.CompleteOpsDispatchIntentsForOps(ctx, hostID, opsID, "succeeded"); err != nil || n != 1 {
		t.Fatalf("ops completion = %d err=%v", n, err)
	}
	opsDone, err := db.GetOperatorAction(ctx, opsAction)
	if err != nil || opsDone.Status != intent.StatusCompleted || opsDone.Outcome != intent.OutcomeSucceeded {
		t.Fatalf("ops intent = %+v err=%v", opsDone, err)
	}

	satisfiedAction := insertAcked(intent.KindPlanConfirm, map[string]any{"jobsQueued": 0})
	if has, err := db.HasAcknowledgedPlanConfirm(ctx, hostID); err != nil || !has {
		t.Fatalf("has acknowledged = %v err=%v", has, err)
	}
	if n, err := db.CompletePlanConfirmIntentsOnSatisfied(ctx, hostID); err != nil || n != 1 {
		t.Fatalf("satisfied completion = %d err=%v", n, err)
	}
	satisfiedDone, err := db.GetOperatorAction(ctx, satisfiedAction)
	if err != nil || satisfiedDone.Status != intent.StatusCompleted || satisfiedDone.Reason != "host-satisfied" {
		t.Fatalf("satisfied intent = %+v err=%v", satisfiedDone, err)
	}

	// host.override completes immediately with outcome=stored and no expiry
	// (A10); it is an admission hint, not a job.
	overrideID := uuid.New()
	if _, err := db.InsertOperatorActions(ctx, []OperatorAction{{
		ActionID: overrideID, Kind: intent.KindHostOverride, SubjectKind: intent.SubjectHost,
		SubjectID: hostID, RequestedBy: "alice", RequestedAt: now, Status: intent.StatusOpen,
		PayloadDoc: json.RawMessage(`{"kind":"pacing","reason":"operator override"}`),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	override, err := db.CompleteOperatorActionImmediate(ctx, overrideID, intent.OutcomeStored, "override-stored", nil, nil)
	if err != nil || override.Status != intent.StatusCompleted || override.Outcome != intent.OutcomeStored {
		t.Fatalf("override intent = %+v err=%v", override, err)
	}
	if override.ExpiresAt != nil {
		t.Fatalf("host.override must not default an expiry, got %v", override.ExpiresAt)
	}
}

func TestOperatorActionBulkOpenAndMissingTable(t *testing.T) {
	db, ctx := scratchDB(t, "operator_bulk")
	hostID := operatorActionTestHost(t, db)
	now := time.Now().UTC()
	openID := uuid.New()
	ackID := uuid.New()
	doneID := uuid.New()
	if _, err := db.InsertOperatorActions(ctx, []OperatorAction{
		{ActionID: openID, Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost, SubjectID: hostID, RequestedBy: "alice", RequestedAt: now, Status: intent.StatusOpen},
		{ActionID: ackID, Kind: intent.KindJobCancel, SubjectKind: intent.SubjectHost, SubjectID: hostID, RequestedBy: "alice", RequestedAt: now, Status: intent.StatusOpen},
		{ActionID: doneID, Kind: intent.KindOpsDispatch, SubjectKind: intent.SubjectHost, SubjectID: hostID, RequestedBy: "alice", RequestedAt: now, Status: intent.StatusOpen},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TransitionOperatorAction(ctx, ackID, intent.StatusAcknowledged, "", "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.TransitionOperatorAction(ctx, doneID, intent.StatusFailed, intent.OutcomeFailed, "test", nil, nil); err != nil {
		t.Fatal(err)
	}
	bulk, err := db.BulkOpenOperatorActions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(bulk[hostID]) != 2 {
		t.Fatalf("bulk open = %+v", bulk[hostID])
	}
	if has, err := db.HasOpenOperatorAction(ctx, hostID, intent.KindPlanConfirm); err != nil || !has {
		t.Fatalf("has open plan confirm = %v err=%v", has, err)
	}
	if has, err := db.HasOpenOperatorAction(ctx, hostID, intent.KindOpsDispatch); err != nil || has {
		t.Fatalf("terminal ops dispatch counted open = %v err=%v", has, err)
	}

	// Rollback before migration 017: the read paths degrade instead of taking
	// the fleet view down; the sweeper is a no-op.
	if _, err := db.Pool.Exec(ctx, `DROP TABLE rm.operator_action`); err != nil {
		t.Fatal(err)
	}
	bulk, err = db.BulkOpenOperatorActions(ctx)
	if err != nil || len(bulk) != 0 {
		t.Fatalf("missing table bulk = %+v err=%v", bulk, err)
	}
	if has, err := db.HasOpenOperatorAction(ctx, hostID, intent.KindPlanConfirm); err != nil || has {
		t.Fatalf("missing table has open = %v err=%v", has, err)
	}
	if n, err := db.ExpireOperatorActions(ctx, now, 10); err != nil || n != 0 {
		t.Fatalf("missing table expire = %d err=%v", n, err)
	}
}
