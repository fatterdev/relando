package store

// Host due hints (C6c follow-up, fleet-ops read path).
//
// The fleet operations contract (O1/O3/O4/O7) added per-request reads to the
// steady /due path: the latest terminal install job (O3), the current
// rm.host_state_current row (O3), the previous rm.host_attention row (O7), the
// host's open operator intents (O1/O7) and the host's non-terminal ops jobs
// (P10). LoadHostDueHints answers all five in one read-only statement, so a
// steady /due pays one transaction instead of five and the O3/O7 writers can
// skip a store call that would be a no-op.
//
// The hints are additive telemetry inputs. They never gate a plan, a job, P9 or
// P14; the callers compare them and fall back to the individual readers
// (LatestTerminalJob, GetHostAttention, ListOpenOperatorActionsForHost,
// ListOpsJobs and the store's own projection read) when a hint is not loaded.
// rm.host_state_current, rm.host_attention and rm.operator_action are optional
// at runtime: a missing table (SQLSTATE 42P01, for example after a rollback)
// degrades to Loaded=false and never takes /due, /parameters or state reporting
// down. rm.ops_job is a core table, like rm.install_job.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
)

// HostDueHints is the additive per-host read the O3 projection writer, the O7
// attention transition and the /due response's ops jobs consume on the steady
// /due path.
type HostDueHints struct {
	// Loaded reports that the hint statement ran. When false the caller must
	// use the individual readers: an optional telemetry table is missing or
	// the read failed.
	Loaded bool
	// TerminalJob is the latest terminal install job, with the same filter and
	// order as LatestTerminalJob. nil means the host has no terminal job.
	TerminalJob *TerminalJobSummary
	// Projection is the current rm.host_state_current row, nil when the host has
	// no projection yet.
	Projection *HostProjectionHint
	// Attention is the persisted rm.host_attention row, nil when the host has
	// never been observed through a per-host path (the first observation).
	Attention *HostAttention
	// OpenActions is the host's open/acknowledged intents, oldest first, with
	// the same filter and order as ListOpenOperatorActionsForHost. It is a
	// non-nil empty slice when Loaded and the host has none.
	OpenActions []OperatorAction
	// OpsJobs is the host's non-terminal ops jobs in the ListOpsJobs response
	// shape, oldest first. It is a non-nil empty slice when Loaded and the host
	// has none.
	OpsJobs []map[string]any
}

// HostProjectionHint is the current rm.host_state_current row in the shape the
// /due projection writer compares before it delegates to RecordHostProjection.
// The fields mirror that writer's read exactly (nullable columns coalesced to
// the empty string), so a hint can never disagree with what the store would
// read a moment later.
type HostProjectionHint struct {
	State      string
	ReleaseID  string
	Reason     string
	PlanDigest string
	UpdatedAt  time.Time
}

// hostDueHintsMissingLog logs the optional-table degradation once per process,
// not once per /due request (the same precedent as rm.host_collection_state and
// rm.operator_action).
var hostDueHintsMissingLog sync.Once

// hostDueHintsSelect is one read-only statement. Every subquery keeps the exact
// filter, coalescing and order of the reader it replaces:
//
//   - terminal job  = LatestTerminalJob (terminalJobStates, updated_at DESC, job_id DESC, LIMIT 1)
//   - projection    = RecordHostProjection's current-row read
//   - attention     = GetHostAttention (normalized in Go)
//   - open actions  = ListOpenOperatorActionsForHost (open/acknowledged host rows, oldest first)
//   - ops jobs      = ListOpsJobs (non-terminal host rows, oldest first)
//
// The open actions and ops jobs are built as JSON arrays with the same field
// names/shape as the readers return; a mismatch between the two is covered by
// TestLoadHostDueHints.
const hostDueHintsSelect = `
SELECT
	(SELECT jsonb_build_object(
		'entryId', j.entry_id,
		'rev', j.rev,
		'state', j.state,
		'exitCode', j.last_exit_code,
		'errorMessage', COALESCE(j.error_message, ''),
		'updatedAt', j.updated_at,
		'compensationStatus', COALESCE(j.compensation_status, ''),
		'compensationEvidenceUri', COALESCE(j.compensation_evidence_uri, '')
	)
	FROM rm.install_job j
	WHERE j.host_id = $1 AND j.state IN ` + terminalJobStates + `
	ORDER BY j.updated_at DESC, j.job_id DESC
	LIMIT 1),
	(SELECT jsonb_build_object(
		'state', c.state,
		'releaseId', COALESCE(c.release_id, ''),
		'reason', COALESCE(c.reason, ''),
		'planDigest', COALESCE(c.plan_digest, ''),
		'updatedAt', c.updated_at
	)
	FROM rm.host_state_current c
	WHERE c.host_id = $1),
	(SELECT jsonb_build_object('state', a.state, 'attention', a.attention)
	FROM rm.host_attention a
	WHERE a.host_id = $1),
	COALESCE((
		SELECT jsonb_agg(jsonb_build_object(
			'actionId', o.action_id,
			'kind', o.kind,
			'subjectKind', o.subject_kind,
			'subjectId', o.subject_id,
			'batchId', o.batch_id,
			'requestedBy', o.requested_by,
			'requestedAt', o.requested_at,
			'expectedDigest', COALESCE(o.expected_digest, ''),
			'status', o.status,
			'ackAt', o.ack_at,
			'completedAt', o.completed_at,
			'outcome', COALESCE(o.outcome, ''),
			'reason', COALESCE(o.reason, ''),
			'expiresAt', o.expires_at,
			'idempotencyKey', COALESCE(o.idempotency_key, ''),
			'requestHash', COALESCE(o.request_hash, ''),
			'resultDoc', o.result_doc,
			'payloadDoc', o.payload_doc
		) ORDER BY o.requested_at, o.action_id)
		FROM rm.operator_action o
		WHERE o.status IN ('open','acknowledged')
		  AND o.subject_kind = 'host' AND o.subject_id = $1
	), '[]'::jsonb),
	COALESCE((
		SELECT jsonb_agg(jsonb_build_object(
			'opsId', o.ops_id,
			'hostId', o.host_id,
			'archiveUri', o.archive_uri,
			'archiveHash', o.archive_hash,
			'entrypoint', o.entrypoint,
			'executorRef', CASE
				WHEN o.executor IS NOT NULL AND o.executor_rev IS NOT NULL
				THEN jsonb_build_object('id', o.executor, 'rev', o.executor_rev)
			END,
			'paramsDoc', COALESCE(o.params_doc,'{}'::jsonb),
			'state', o.state
		) ORDER BY o.created_at, o.ops_id)
		FROM rm.ops_job o
		WHERE o.host_id = $1 AND o.state NOT IN ` + terminalJobStates + `
	), '[]'::jsonb)`

// LoadHostDueHints reads the O3/O7 hint rows for one host in one statement. It
// performs no write and never classifies: the caller compares the projection
// hint with the state it computed and still delegates every write decision to
// RecordHostProjection / PutHostAttention.
//
// An unknown host is not an error: every subquery returns no row and the result
// is Loaded with nil hints (the caller has already validated the host through
// LoadHostDueInputs).
func (db *DB) LoadHostDueHints(ctx context.Context, hostID string) (HostDueHints, error) {
	if hostID == "" {
		return HostDueHints{}, fmt.Errorf("host due hints: hostId required (fail-closed)")
	}
	var terminalRaw, projectionRaw, attentionRaw, actionsRaw, opsJobsRaw []byte
	err := db.Pool.QueryRow(ctx, hostDueHintsSelect, hostID).
		Scan(&terminalRaw, &projectionRaw, &attentionRaw, &actionsRaw, &opsJobsRaw)
	if err != nil {
		if isUndefinedTable(err) {
			hostDueHintsMissingLog.Do(func() {
				log.Printf("host due hints are unavailable (SQLSTATE 42P01); the O3 projection and O7 attention readers fall back to their per-request reads until the optional tables are migrated: %v", err)
			})
			return HostDueHints{}, nil
		}
		return HostDueHints{}, err
	}

	out := HostDueHints{Loaded: true, OpenActions: []OperatorAction{}, OpsJobs: []map[string]any{}}
	if len(terminalRaw) > 0 {
		var doc hostDueHintTerminalJob
		if err := json.Unmarshal(terminalRaw, &doc); err != nil {
			return HostDueHints{}, fmt.Errorf("host due hints: terminal job: %w", err)
		}
		summary := doc.summary()
		out.TerminalJob = &summary
	}
	if len(projectionRaw) > 0 {
		var doc hostDueHintProjection
		if err := json.Unmarshal(projectionRaw, &doc); err != nil {
			return HostDueHints{}, fmt.Errorf("host due hints: projection: %w", err)
		}
		hint := HostProjectionHint{
			State:      doc.State,
			ReleaseID:  doc.ReleaseID,
			Reason:     doc.Reason,
			PlanDigest: doc.PlanDigest,
			UpdatedAt:  doc.UpdatedAt.UTC(),
		}
		out.Projection = &hint
	}
	if len(attentionRaw) > 0 {
		var doc hostDueHintAttention
		if err := json.Unmarshal(attentionRaw, &doc); err != nil {
			return HostDueHints{}, fmt.Errorf("host due hints: attention: %w", err)
		}
		out.Attention = &HostAttention{
			HostID: hostID, State: doc.State,
			Attention: normalizeAttention(doc.Attention), Exists: true,
		}
	}
	if len(actionsRaw) > 0 {
		if err := json.Unmarshal(actionsRaw, &out.OpenActions); err != nil {
			return HostDueHints{}, fmt.Errorf("host due hints: open actions: %w", err)
		}
		for i := range out.OpenActions {
			normalizeHintAction(&out.OpenActions[i])
		}
	}
	if len(opsJobsRaw) > 0 {
		var docs []hostDueHintOpsJob
		if err := json.Unmarshal(opsJobsRaw, &docs); err != nil {
			return HostDueHints{}, fmt.Errorf("host due hints: ops jobs: %w", err)
		}
		for _, doc := range docs {
			out.OpsJobs = append(out.OpsJobs, doc.listRow())
		}
	}
	return out, nil
}

// normalizeHintAction makes a hint action identical to the row scanner's
// result: timestamps normalized to UTC (the hint crosses a JSON rendering, the
// reader scans the column directly) and a JSON null document mapped back to the
// nil RawMessage a NULL jsonb column scans to.
func normalizeHintAction(a *OperatorAction) {
	a.RequestedAt = a.RequestedAt.UTC()
	if a.AckAt != nil {
		at := a.AckAt.UTC()
		a.AckAt = &at
	}
	if a.CompletedAt != nil {
		at := a.CompletedAt.UTC()
		a.CompletedAt = &at
	}
	if a.ExpiresAt != nil {
		at := a.ExpiresAt.UTC()
		a.ExpiresAt = &at
	}
	a.ResultDoc = normalizeHintDoc(a.ResultDoc)
	a.PayloadDoc = normalizeHintDoc(a.PayloadDoc)
}

// normalizeHintDoc maps the JSON null jsonb_build_object emits for a NULL
// column back to the nil RawMessage the row scanner returns, so a hint action
// and a read action compare equal.
func normalizeHintDoc(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return raw
}

type hostDueHintTerminalJob struct {
	EntryID                 string    `json:"entryId"`
	Rev                     int       `json:"rev"`
	State                   string    `json:"state"`
	ExitCode                *int      `json:"exitCode"`
	ErrorMessage            string    `json:"errorMessage"`
	UpdatedAt               time.Time `json:"updatedAt"`
	CompensationStatus      string    `json:"compensationStatus"`
	CompensationEvidenceURI string    `json:"compensationEvidenceUri"`
}

func (d hostDueHintTerminalJob) summary() TerminalJobSummary {
	return TerminalJobSummary{
		EntryID:                 d.EntryID,
		Rev:                     d.Rev,
		State:                   d.State,
		ExitCode:                d.ExitCode,
		ErrorMessage:            d.ErrorMessage,
		UpdatedAt:               d.UpdatedAt.UTC(),
		CompensationStatus:      d.CompensationStatus,
		CompensationEvidenceURI: d.CompensationEvidenceURI,
	}
}

type hostDueHintProjection struct {
	State      string    `json:"state"`
	ReleaseID  string    `json:"releaseId"`
	Reason     string    `json:"reason"`
	PlanDigest string    `json:"planDigest"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type hostDueHintAttention struct {
	State     string   `json:"state"`
	Attention []string `json:"attention"`
}

// hostDueHintOpsJob is the JSON shape of one non-terminal ops job. It mirrors
// the map ListOpsJobs builds: the UUID and params document are the only values
// that need decoding; the optional fields stay nil when the column is NULL.
type hostDueHintOpsJob struct {
	OpsID       uuid.UUID               `json:"opsId"`
	HostID      string                  `json:"hostId"`
	ArchiveURI  *string                 `json:"archiveUri"`
	ArchiveHash *string                 `json:"archiveHash"`
	Entrypoint  *string                 `json:"entrypoint"`
	ExecutorRef *hostDueHintExecutorRef `json:"executorRef"`
	ParamsDoc   json.RawMessage         `json:"paramsDoc"`
	State       string                  `json:"state"`
}

type hostDueHintExecutorRef struct {
	ID  string `json:"id"`
	Rev int    `json:"rev"`
}

// listRow returns the exact map ListOpsJobs returns for the same row.
func (d hostDueHintOpsJob) listRow() map[string]any {
	m := map[string]any{
		"opsId": d.OpsID.String(), "hostId": d.HostID, "state": d.State,
		"paramsDoc": d.ParamsDoc,
	}
	if d.ArchiveURI != nil {
		m["archiveUri"] = *d.ArchiveURI
	}
	if d.ArchiveHash != nil {
		m["archiveHash"] = *d.ArchiveHash
	}
	if d.Entrypoint != nil {
		m["entrypoint"] = *d.Entrypoint
	}
	if d.ExecutorRef != nil {
		m["executorRef"] = map[string]any{"id": d.ExecutorRef.ID, "rev": d.ExecutorRef.Rev}
	}
	return m
}
