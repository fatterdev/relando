package store

// O1 operator intents (fleet operations contract §4).
//
// rm.operator_action is written by the per-host control paths and read per
// request for FleetRow openAction* (never in the cached fleet pass, I4). The
// state machine and the document redaction/cap live in internal/intent; this
// file is the single SQL writer. Audit events are written for the request and
// for terminal transitions only (spec §4.1); the expiry sweep is metric-only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AuditRecord is an audit event written in the same transaction as the intent
// write it describes. A nil record writes no audit.
type AuditRecord struct {
	Actor   string
	Action  string
	Subject string
	Payload any
}

// OperatorAction is one rm.operator_action row. Pointer fields map to nullable
// columns: absent means "not recorded" (never a zero that could look fresh).
type OperatorAction struct {
	ActionID       uuid.UUID          `json:"actionId"`
	Kind           intent.Kind        `json:"kind"`
	SubjectKind    intent.SubjectKind `json:"subjectKind"`
	SubjectID      string             `json:"subjectId"`
	BatchID        *uuid.UUID         `json:"batchId,omitempty"`
	RequestedBy    string             `json:"requestedBy"`
	RequestedAt    time.Time          `json:"requestedAt"`
	ExpectedDigest string             `json:"expectedDigest,omitempty"`
	Status         intent.Status      `json:"status"`
	AckAt          *time.Time         `json:"ackAt,omitempty"`
	CompletedAt    *time.Time         `json:"completedAt,omitempty"`
	Outcome        intent.Outcome     `json:"outcome,omitempty"`
	Reason         string             `json:"reason,omitempty"`
	ExpiresAt      *time.Time         `json:"expiresAt,omitempty"`
	IdempotencyKey string             `json:"idempotencyKey,omitempty"`
	RequestHash    string             `json:"requestHash,omitempty"`
	ResultDoc      json.RawMessage    `json:"resultDoc,omitempty"`
	PayloadDoc     json.RawMessage    `json:"payloadDoc,omitempty"`
}

const operatorActionColumns = `action_id, kind, subject_kind, subject_id, batch_id,
	requested_by, requested_at, COALESCE(expected_digest,''), status, ack_at, completed_at,
	COALESCE(outcome,''), COALESCE(reason,''), expires_at, COALESCE(idempotency_key,''),
	COALESCE(request_hash,''), result_doc, payload_doc`

type operatorActionScanner interface {
	Scan(dest ...any) error
}

func scanOperatorAction(row operatorActionScanner) (OperatorAction, error) {
	var (
		a          OperatorAction
		kind       string
		subject    string
		status     string
		outcome    string
		resultDoc  []byte
		payloadDoc []byte
	)
	if err := row.Scan(&a.ActionID, &kind, &subject, &a.SubjectID, &a.BatchID,
		&a.RequestedBy, &a.RequestedAt, &a.ExpectedDigest, &status, &a.AckAt, &a.CompletedAt,
		&outcome, &a.Reason, &a.ExpiresAt, &a.IdempotencyKey, &a.RequestHash,
		&resultDoc, &payloadDoc); err != nil {
		return OperatorAction{}, err
	}
	a.Kind = intent.Kind(kind)
	a.SubjectKind = intent.SubjectKind(subject)
	a.Status = intent.Status(status)
	a.Outcome = intent.Outcome(outcome)
	if len(resultDoc) > 0 {
		a.ResultDoc = json.RawMessage(resultDoc)
	}
	if len(payloadDoc) > 0 {
		a.PayloadDoc = json.RawMessage(payloadDoc)
	}
	return a, nil
}

func validateOperatorAction(a OperatorAction) error {
	if a.ActionID == uuid.Nil {
		return fmt.Errorf("operator action: actionId required (fail-closed)")
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("operator action: unknown kind %q (fail-closed)", a.Kind)
	}
	if !a.SubjectKind.Valid() {
		return fmt.Errorf("operator action: unknown subjectKind %q (fail-closed)", a.SubjectKind)
	}
	if strings.TrimSpace(a.SubjectID) == "" {
		return fmt.Errorf("operator action: subjectId required (fail-closed)")
	}
	if strings.TrimSpace(a.RequestedBy) == "" {
		return fmt.Errorf("operator action: requestedBy required (fail-closed)")
	}
	if !a.Status.Valid() {
		return fmt.Errorf("operator action: unknown status %q (fail-closed)", a.Status)
	}
	return nil
}

// normalizeOperatorAction fills the server-side defaults: requested_at when
// absent and the 24h expiry for every kind except host.override (A10).
func normalizeOperatorAction(a OperatorAction, now time.Time) OperatorAction {
	if a.RequestedAt.IsZero() {
		a.RequestedAt = now.UTC()
	}
	if a.ExpiresAt == nil && a.Kind != intent.KindHostOverride {
		exp := intent.ExpiresAt(a.RequestedAt, intent.DefaultTTL)
		a.ExpiresAt = &exp
	}
	return a
}

func placeholders(start, count int) string {
	var b strings.Builder
	for i := 0; i < count; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(start + i))
	}
	return b.String()
}

func operatorActionArgs(a OperatorAction) []any {
	resultDoc, _ := intent.CapAndRedact(a.ResultDoc)
	payloadDoc, _ := intent.CapAndRedact(a.PayloadDoc)
	return []any{
		a.ActionID, string(a.Kind), string(a.SubjectKind), a.SubjectID, a.BatchID,
		a.RequestedBy, a.RequestedAt, nullableText(a.ExpectedDigest), string(a.Status),
		a.AckAt, a.CompletedAt, nullableText(string(a.Outcome)), nullableText(a.Reason),
		a.ExpiresAt, nullableText(a.IdempotencyKey), nullableText(a.RequestHash),
		nullableJSON(resultDoc), nullableJSON(payloadDoc),
	}
}

const operatorActionInsert = `INSERT INTO rm.operator_action (
	action_id, kind, subject_kind, subject_id, batch_id, requested_by, requested_at,
	expected_digest, status, ack_at, completed_at, outcome, reason, expires_at,
	idempotency_key, request_hash, result_doc, payload_doc
) VALUES `

// InsertOperatorActions inserts a batch of intents in one transaction (A8) and
// writes at most one request audit event in the same transaction. A partial
// unique conflict (an open/acknowledged intent for the same kind+subject) is
// skipped, not an error: the caller turns the missing action id into an
// explicit `conflict` skip. The returned set names the rows that were inserted.
func (db *DB) InsertOperatorActions(ctx context.Context, actions []OperatorAction, audit *AuditRecord) (map[uuid.UUID]struct{}, error) {
	inserted := map[uuid.UUID]struct{}{}
	if len(actions) == 0 && audit == nil {
		return inserted, nil
	}
	now := time.Now().UTC()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if len(actions) > 0 {
		var sql strings.Builder
		sql.WriteString(operatorActionInsert)
		args := make([]any, 0, len(actions)*18)
		for i, raw := range actions {
			action := normalizeOperatorAction(raw, now)
			if err := validateOperatorAction(action); err != nil {
				return nil, err
			}
			if i > 0 {
				sql.WriteByte(',')
			}
			sql.WriteByte('(')
			sql.WriteString(placeholders(len(args)+1, 18))
			sql.WriteByte(')')
			args = append(args, operatorActionArgs(action)...)
		}
		sql.WriteString(` ON CONFLICT DO NOTHING RETURNING action_id`)
		rows, err := tx.Query(ctx, sql.String(), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			inserted[id] = struct{}{}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if audit != nil {
		if err := AuditTx(ctx, tx, audit.Actor, audit.Action, audit.Subject, audit.Payload); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return inserted, nil
}

// InsertOperatorActionReceipt stores the idempotent batch response row. It is
// terminal immediately (subject_kind=batch, status=completed): it is a request
// receipt, not an actionable intent. inserted=false means the idempotency key
// already exists (the caller returns the stored response or 409).
func (db *DB) InsertOperatorActionReceipt(ctx context.Context, receipt OperatorAction, audit *AuditRecord) (bool, error) {
	receipt = normalizeOperatorAction(receipt, time.Now().UTC())
	if err := validateOperatorAction(receipt); err != nil {
		return false, err
	}
	if strings.TrimSpace(receipt.IdempotencyKey) == "" {
		return false, fmt.Errorf("operator action receipt: idempotencyKey required (fail-closed)")
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	args := operatorActionArgs(receipt)
	var id uuid.UUID
	err = tx.QueryRow(ctx, operatorActionInsert+
		`(`+placeholders(1, 18)+`) ON CONFLICT (idempotency_key) DO NOTHING RETURNING action_id`, args...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if audit != nil {
		if err := AuditTx(ctx, tx, audit.Actor, audit.Action, audit.Subject, audit.Payload); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// GetOperatorAction returns one intent by id.
func (db *DB) GetOperatorAction(ctx context.Context, id uuid.UUID) (OperatorAction, error) {
	a, err := scanOperatorAction(db.Pool.QueryRow(ctx,
		`SELECT `+operatorActionColumns+` FROM rm.operator_action WHERE action_id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrNotFound
	}
	return a, err
}

// GetOperatorActionByKey returns the stored idempotency receipt for key.
func (db *DB) GetOperatorActionByKey(ctx context.Context, key string) (OperatorAction, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return OperatorAction{}, ErrNotFound
	}
	a, err := scanOperatorAction(db.Pool.QueryRow(ctx,
		`SELECT `+operatorActionColumns+` FROM rm.operator_action WHERE idempotency_key=$1`, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrNotFound
	}
	return a, err
}

// OperatorActionFilter is the list filter for GET /operator-actions.
type OperatorActionFilter struct {
	Status    intent.Status
	HostID    string
	ReleaseID string
	Limit     int
}

// ListOperatorActions returns intents newest first. An invalid status is a
// fail-closed error; the HTTP layer maps it to 400.
func (db *DB) ListOperatorActions(ctx context.Context, filter OperatorActionFilter) ([]OperatorAction, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	args := []any{}
	where := []string{"1=1"}
	if filter.Status != "" {
		if !filter.Status.Valid() {
			return nil, fmt.Errorf("unknown operator action status %q (fail-closed)", filter.Status)
		}
		args = append(args, string(filter.Status))
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if strings.TrimSpace(filter.HostID) != "" {
		args = append(args, strings.TrimSpace(filter.HostID))
		where = append(where, fmt.Sprintf("subject_kind='host' AND subject_id=$%d", len(args)))
	}
	if strings.TrimSpace(filter.ReleaseID) != "" {
		args = append(args, strings.TrimSpace(filter.ReleaseID))
		where = append(where, fmt.Sprintf("payload_doc->>'releaseId'=$%d", len(args)))
	}
	args = append(args, limit)
	rows, err := db.Pool.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY requested_at DESC, action_id DESC
		LIMIT $`+fmt.Sprintf("%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperatorAction{}
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListHostOperatorActions is ListOperatorActions scoped to one host.
func (db *DB) ListHostOperatorActions(ctx context.Context, hostID string, limit int) ([]OperatorAction, error) {
	return db.ListOperatorActions(ctx, OperatorActionFilter{HostID: hostID, Limit: limit})
}

// ListOpenOperatorActionsForHost returns the open/acknowledged intents for one
// host, oldest first. The per-host notification transition reads it to decide
// the actionStuck attention kind (the fleet projection reads the same rows in
// bulk). A database without migration 017 degrades to an empty slice, exactly
// like BulkOpenOperatorActions, so a rollback cannot turn /due into an error.
func (db *DB) ListOpenOperatorActionsForHost(ctx context.Context, hostID string) ([]OperatorAction, error) {
	if hostID == "" {
		return nil, fmt.Errorf("list open operator actions: hostId required (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE status IN ('open','acknowledged') AND subject_kind='host' AND subject_id=$1
		ORDER BY requested_at, action_id`, hostID)
	if err != nil {
		if isUndefinedTable(err) {
			operatorActionTableMissingLog.Do(func() {
				log.Printf("rm.operator_action is missing (SQLSTATE 42P01); host action attention degrades to empty until migration 017 is applied")
			})
			return []OperatorAction{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := []OperatorAction{}
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		if isUndefinedTable(err) {
			return []OperatorAction{}, nil
		}
		return nil, err
	}
	return out, nil
}

// HasOpenOperatorAction reports whether an open/acknowledged intent exists for
// (kind, host). The table is optional at runtime: a database without migration
// 017 degrades to false (the kill switch is the explicit rollback).
func (db *DB) HasOpenOperatorAction(ctx context.Context, hostID string, kind intent.Kind) (bool, error) {
	if !kind.Valid() {
		return false, fmt.Errorf("unknown operator action kind %q (fail-closed)", kind)
	}
	var exists bool
	err := db.Pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM rm.operator_action
			WHERE kind=$1 AND subject_kind='host' AND subject_id=$2
			  AND status IN ('open','acknowledged'))`, string(kind), hostID).Scan(&exists)
	if err != nil {
		if isUndefinedTable(err) {
			operatorActionTableMissingLog.Do(func() {
				log.Printf("rm.operator_action is missing (SQLSTATE 42P01); operator intents degrade to disabled until migration 017 is applied")
			})
			return false, nil
		}
		return false, err
	}
	return exists, nil
}

// BulkOpenOperatorActions returns every open/acknowledged host intent, grouped
// by host and ordered oldest first. The fleet projection reads it once per
// request (like BulkFleetJobs); it is never part of the cached fleet pass.
func (db *DB) BulkOpenOperatorActions(ctx context.Context) (map[string][]OperatorAction, error) {
	out := map[string][]OperatorAction{}
	rows, err := db.Pool.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE status IN ('open','acknowledged') AND subject_kind='host'
		ORDER BY subject_id, requested_at, action_id`)
	if err != nil {
		if isUndefinedTable(err) {
			operatorActionTableMissingLog.Do(func() {
				log.Printf("rm.operator_action is missing (SQLSTATE 42P01); Fleet openAction fields degrade to empty until migration 017 is applied")
			})
			return out, nil
		}
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			return nil, err
		}
		out[a.SubjectID] = append(out[a.SubjectID], a)
	}
	if err := rows.Err(); err != nil {
		if isUndefinedTable(err) {
			operatorActionTableMissingLog.Do(func() {
				log.Printf("rm.operator_action is missing (SQLSTATE 42P01); Fleet openAction fields degrade to empty until migration 017 is applied")
			})
			return map[string][]OperatorAction{}, nil
		}
		return nil, err
	}
	return out, nil
}

var operatorActionTableMissingLog sync.Once

// TransitionOperatorAction applies one state-machine transition and writes the
// terminal audit event in the same transaction. A same-status request is an
// idempotent no-op (returns the current row); every other illegal transition is
// ErrConflict. The caller passes a nil audit for an ack (audit request/terminal
// only).
func (db *DB) TransitionOperatorAction(ctx context.Context, id uuid.UUID, to intent.Status, outcome intent.Outcome, reason string, resultDoc json.RawMessage, audit *AuditRecord) (OperatorAction, error) {
	if !to.Valid() {
		return OperatorAction{}, fmt.Errorf("unknown operator action status %q (fail-closed)", to)
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return OperatorAction{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	current, err := scanOperatorAction(tx.QueryRow(ctx,
		`SELECT `+operatorActionColumns+` FROM rm.operator_action WHERE action_id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrNotFound
	}
	if err != nil {
		return OperatorAction{}, err
	}
	if current.Status == to {
		if err := tx.Commit(ctx); err != nil {
			return OperatorAction{}, err
		}
		return current, nil
	}
	if err := intent.TransitionAllowed(current.Status, to); err != nil {
		return OperatorAction{}, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	if outcome == "" {
		if to == intent.StatusAcknowledged {
			outcome = intent.AckOutcome(current.Kind)
		} else {
			return OperatorAction{}, fmt.Errorf("operator action %s: outcome required for %s (fail-closed)", id, to)
		}
	}
	resultDoc, _ = intent.CapAndRedact(resultDoc)
	updated, err := scanOperatorAction(tx.QueryRow(ctx, `
		UPDATE rm.operator_action
		SET status=$1,
		    ack_at = CASE WHEN $1='acknowledged' THEN now() ELSE ack_at END,
		    completed_at = CASE WHEN $1 IN ('completed','failed','expired','cancelled') THEN now() ELSE completed_at END,
		    outcome = COALESCE($2, outcome),
		    reason = COALESCE(NULLIF($3,''), reason),
		    result_doc = COALESCE($4, result_doc)
		WHERE action_id=$5
		RETURNING `+operatorActionColumns,
		string(to), nullableText(string(outcome)), reason, nullableJSON(resultDoc), id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrConflict
	}
	if err != nil {
		return OperatorAction{}, err
	}
	if audit != nil {
		if err := AuditTx(ctx, tx, audit.Actor, audit.Action, audit.Subject, audit.Payload); err != nil {
			return OperatorAction{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return OperatorAction{}, err
	}
	return updated, nil
}

// CompleteOperatorActionImmediate acknowledges and completes an intent in one
// transaction. It is used when materialization and observation are the same
// event (job.cancel applied to `cancelled`, host.override stored; A10). An
// already-completed row is an idempotent no-op.
func (db *DB) CompleteOperatorActionImmediate(ctx context.Context, id uuid.UUID, outcome intent.Outcome, reason string, resultDoc json.RawMessage, audit *AuditRecord) (OperatorAction, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return OperatorAction{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := scanOperatorAction(tx.QueryRow(ctx,
		`SELECT `+operatorActionColumns+` FROM rm.operator_action WHERE action_id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrNotFound
	}
	if err != nil {
		return OperatorAction{}, err
	}
	if current.Status.Terminal() {
		if err := tx.Commit(ctx); err != nil {
			return OperatorAction{}, err
		}
		return current, nil
	}
	if current.Status == intent.StatusOpen {
		if err := intent.TransitionAllowed(current.Status, intent.StatusAcknowledged); err != nil {
			return OperatorAction{}, fmt.Errorf("%w: %v", ErrConflict, err)
		}
	}
	if err := intent.TransitionAllowed(intent.StatusAcknowledged, intent.StatusCompleted); err != nil {
		return OperatorAction{}, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	if outcome == "" {
		return OperatorAction{}, fmt.Errorf("operator action %s: outcome required (fail-closed)", id)
	}
	resultDoc, _ = intent.CapAndRedact(resultDoc)
	updated, err := scanOperatorAction(tx.QueryRow(ctx, `
		UPDATE rm.operator_action
		SET status='completed', ack_at=COALESCE(ack_at, now()), completed_at=now(),
		    outcome=$1, reason=COALESCE(NULLIF($2,''), reason), result_doc=COALESCE($3, result_doc)
		WHERE action_id=$4
		RETURNING `+operatorActionColumns,
		string(outcome), reason, nullableJSON(resultDoc), id))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorAction{}, ErrConflict
	}
	if err != nil {
		return OperatorAction{}, err
	}
	if audit != nil {
		if err := AuditTx(ctx, tx, audit.Actor, audit.Action, audit.Subject, audit.Payload); err != nil {
			return OperatorAction{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return OperatorAction{}, err
	}
	return updated, nil
}

// ExpireOperatorActions closes open/acknowledged intents past expires_at. It is
// metric-only by design (spec §4.1): no audit event is written per sweep.
func (db *DB) ExpireOperatorActions(ctx context.Context, now time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	ct, err := db.Pool.Exec(ctx, `
		WITH due AS (
			SELECT action_id FROM rm.operator_action
			WHERE status IN ('open','acknowledged')
			  AND expires_at IS NOT NULL AND expires_at <= $1
			ORDER BY expires_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE rm.operator_action a
		SET status='expired', completed_at=$1, outcome='expired',
		    reason=COALESCE(a.reason, 'expires-at')
		FROM due
		WHERE a.action_id = due.action_id`, now.UTC(), limit)
	if err != nil {
		if isUndefinedTable(err) {
			operatorActionTableMissingLog.Do(func() {
				log.Printf("rm.operator_action is missing (SQLSTATE 42P01); the intent expiry sweep is disabled until migration 017 is applied")
			})
			return 0, nil
		}
		return 0, err
	}
	return ct.RowsAffected(), nil
}

// HasAcknowledgedPlanConfirm reports whether hostID has an acknowledged
// plan.confirm intent. It gates the satisfied-host completion on the report
// path, so a normal report pays one indexed EXISTS and no plan evaluation.
func (db *DB) HasAcknowledgedPlanConfirm(ctx context.Context, hostID string) (bool, error) {
	var exists bool
	err := db.Pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM rm.operator_action
			WHERE kind='plan.confirm' AND subject_kind='host' AND subject_id=$1
			  AND status='acknowledged')`, hostID).Scan(&exists)
	if err != nil {
		if isUndefinedTable(err) {
			return false, nil
		}
		return false, err
	}
	return exists, nil
}

// CompletePlanConfirmIntentsForHost observes the install jobs created by every
// acknowledged plan.confirm intent for hostID and completes/fails them when all
// of those jobs are terminal. It is called after a terminal job transition.
//
// Completion is bound to the intent's expected plan digest: a plan change
// cancels the old jobs (SyncPlanInstallJobs), so the old intent observes a
// terminal set and the new plan requires a new intent. It never completes on
// `queued` (coordinator decision 1).
func (db *DB) CompletePlanConfirmIntentsForHost(ctx context.Context, hostID string) (int, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE kind='plan.confirm' AND subject_kind='host' AND subject_id=$1
		  AND status='acknowledged'
		ORDER BY requested_at
		FOR UPDATE`, hostID)
	if err != nil {
		if isUndefinedTable(err) {
			return 0, nil
		}
		return 0, err
	}
	var pending []OperatorAction
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	completed := 0
	for _, action := range pending {
		outcome, ok, reason, err := planConfirmOutcome(ctx, tx, action)
		if err != nil {
			return completed, err
		}
		if !ok {
			continue
		}
		to := intent.StatusCompleted
		if outcome == intent.OutcomeFailed {
			to = intent.StatusFailed
		}
		if err := completeIntentTx(ctx, tx, action, to, outcome, reason); err != nil {
			return completed, err
		}
		completed++
	}
	if err := tx.Commit(ctx); err != nil {
		return completed, err
	}
	return completed, nil
}

// planConfirmOutcome reads the jobs for the intent's plan digest and returns
// the terminal outcome. ok=false means at least one job is still non-terminal
// (or the intent never created jobs, so the satisfied-host hook owns it).
func planConfirmOutcome(ctx context.Context, tx pgx.Tx, action OperatorAction) (intent.Outcome, bool, string, error) {
	digest := strings.TrimSpace(action.ExpectedDigest)
	if digest == "" {
		var doc struct {
			PlanDigest string `json:"planDigest"`
		}
		_ = json.Unmarshal(action.ResultDoc, &doc)
		digest = strings.TrimSpace(doc.PlanDigest)
	}
	if digest == "" {
		return "", false, "", nil
	}
	rows, err := tx.Query(ctx, `
		SELECT state FROM rm.install_job
		WHERE host_id=$1 AND plan_digest=$2`, action.SubjectID, digest)
	if err != nil {
		return "", false, "", err
	}
	states := []string{}
	for rows.Next() {
		var state string
		if err := rows.Scan(&state); err != nil {
			rows.Close()
			return "", false, "", err
		}
		states = append(states, state)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", false, "", err
	}
	if len(states) == 0 {
		// No job ever materialized for this digest. A confirmed plan with zero
		// queued steps is completed by the satisfied-host hook; a plan that
		// disappeared after queuing is failed.
		var doc struct {
			JobsQueued int `json:"jobsQueued"`
		}
		_ = json.Unmarshal(action.ResultDoc, &doc)
		if doc.JobsQueued == 0 {
			return "", false, "", nil
		}
		return intent.OutcomeFailed, true, "plan-disappeared", nil
	}
	outcome, ok := intent.CompletionOutcome(states)
	if !ok {
		return "", false, "", nil
	}
	reason := ""
	if outcome == intent.OutcomeFailed {
		reason = "jobs-failed"
	}
	return outcome, true, reason, nil
}

// CompletePlanConfirmIntentsOnSatisfied completes acknowledged plan.confirm
// intents when the host has no remaining steps and no blocking reason. It is
// called from the report path only, and only after a cheap EXISTS gate.
func (db *DB) CompletePlanConfirmIntentsOnSatisfied(ctx context.Context, hostID string) (int, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE kind='plan.confirm' AND subject_kind='host' AND subject_id=$1
		  AND status='acknowledged'
		ORDER BY requested_at
		FOR UPDATE`, hostID)
	if err != nil {
		if isUndefinedTable(err) {
			return 0, nil
		}
		return 0, err
	}
	var pending []OperatorAction
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, action := range pending {
		if err := completeIntentTx(ctx, tx, action, intent.StatusCompleted, intent.OutcomeSucceeded, "host-satisfied"); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(pending), nil
}

// CompleteJobRetryIntentsForJob completes the acknowledged job.retry intent
// whose recorded jobId matches when that job reaches a terminal state.
func (db *DB) CompleteJobRetryIntentsForJob(ctx context.Context, hostID string, jobID uuid.UUID, state string) (int, error) {
	if !isTerminalJobState(state) {
		return 0, nil
	}
	outcome, ok := intent.CompletionOutcome([]string{state})
	if !ok {
		return 0, nil
	}
	return db.completeIntentsMatching(ctx, hostID, intent.KindJobRetry, "jobId", jobID.String(), outcome)
}

// CompleteOpsDispatchIntentsForOps completes the acknowledged ops.dispatch
// intent whose recorded opsId matches when the OpsJob reaches a terminal state.
func (db *DB) CompleteOpsDispatchIntentsForOps(ctx context.Context, hostID string, opsID uuid.UUID, state string) (int, error) {
	if !isTerminalJobState(state) {
		return 0, nil
	}
	outcome, ok := intent.CompletionOutcome([]string{state})
	if !ok {
		return 0, nil
	}
	return db.completeIntentsMatching(ctx, hostID, intent.KindOpsDispatch, "opsId", opsID.String(), outcome)
}

func (db *DB) completeIntentsMatching(ctx context.Context, hostID string, kind intent.Kind, docKey, docValue string, outcome intent.Outcome) (int, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+operatorActionColumns+`
		FROM rm.operator_action
		WHERE kind=$1 AND subject_kind='host' AND subject_id=$2 AND status='acknowledged'
		ORDER BY requested_at
		FOR UPDATE`, string(kind), hostID)
	if err != nil {
		if isUndefinedTable(err) {
			return 0, nil
		}
		return 0, err
	}
	var pending []OperatorAction
	for rows.Next() {
		a, err := scanOperatorAction(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	completed := 0
	for _, action := range pending {
		var doc map[string]any
		if err := json.Unmarshal(action.ResultDoc, &doc); err != nil {
			continue
		}
		got, _ := doc[docKey].(string)
		if got != docValue {
			continue
		}
		to := intent.StatusCompleted
		reason := ""
		if outcome == intent.OutcomeFailed {
			to = intent.StatusFailed
			reason = "job-failed"
		}
		if err := completeIntentTx(ctx, tx, action, to, outcome, reason); err != nil {
			return completed, err
		}
		completed++
	}
	if err := tx.Commit(ctx); err != nil {
		return completed, err
	}
	return completed, nil
}

func completeIntentTx(ctx context.Context, tx pgx.Tx, action OperatorAction, to intent.Status, outcome intent.Outcome, reason string) error {
	_, err := tx.Exec(ctx, `
		UPDATE rm.operator_action
		SET status=$1, completed_at=now(), outcome=$2, reason=COALESCE(NULLIF($3,''), reason)
		WHERE action_id=$4`, string(to), string(outcome), reason, action.ActionID)
	if err != nil {
		return err
	}
	return AuditTx(ctx, tx, "system:engine", "operator.action.complete", action.SubjectID, map[string]any{
		"actionId": action.ActionID.String(),
		"kind":     string(action.Kind),
		"status":   string(to),
		"outcome":  string(outcome),
		"reason":   reason,
	})
}

func isTerminalJobState(state string) bool {
	switch state {
	case "succeeded", "failed", "cancelled":
		return true
	}
	return false
}

// GetInstallJobState returns the current state and plan digest for a job. A
// missing job is found=false (the transition path may insert a new job).
func (db *DB) GetInstallJobState(ctx context.Context, hostID string, jobID uuid.UUID) (state, planDigest string, found bool, err error) {
	err = db.Pool.QueryRow(ctx, `
		SELECT state, COALESCE(plan_digest,'') FROM rm.install_job
		WHERE job_id=$1 AND host_id=$2`, jobID, hostID).Scan(&state, &planDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return state, planDigest, true, nil
}
