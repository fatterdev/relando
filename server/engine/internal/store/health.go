package store

// Agent health heartbeat and step progress (O5).
//
// Health is latest-only: the Agent control goroutine upserts one row per host.
// A row may exist with reported_at NULL when only the /due activity touch ran,
// so "health present" is reported_at IS NOT NULL and an old Agent never looks
// live by accident (I5 fail-closed).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// HostHealth is the latest health snapshot for one host. Pointer fields map to
// nullable columns: absent means the Agent did not report that signal.
type HostHealth struct {
	HostID           string
	ReportedAt       *time.Time
	LastDueAt        *time.Time
	Version          string
	LastTickAt       *time.Time
	TickLagSeconds   *int
	QueueDepth       *int
	Lease            string
	CurrentStep      string
	LastError        string
	ProbeHealth      json.RawMessage
	DiskFreeBytes    *int64
	SQLiteOK         *bool
	ClockSkewSeconds *int
	Capabilities     json.RawMessage
}

const hostHealthSelect = `host_id, reported_at, last_due_at, COALESCE(version,''),
	last_tick_at, tick_lag_seconds, queue_depth, COALESCE(lease,''),
	COALESCE(current_step,''), COALESCE(last_error,''),
	COALESCE(probe_health::text, ''), disk_free_bytes, sqlite_ok,
	clock_skew_seconds, COALESCE(capabilities::text, '')`

func scanHostHealth(row pgx.Row) (HostHealth, error) {
	var (
		h   HostHealth
		ph  string
		cap string
	)
	if err := row.Scan(&h.HostID, &h.ReportedAt, &h.LastDueAt, &h.Version,
		&h.LastTickAt, &h.TickLagSeconds, &h.QueueDepth, &h.Lease,
		&h.CurrentStep, &h.LastError, &ph, &h.DiskFreeBytes, &h.SQLiteOK,
		&h.ClockSkewSeconds, &cap); err != nil {
		return HostHealth{}, err
	}
	if ph != "" {
		h.ProbeHealth = json.RawMessage(ph)
	}
	if cap != "" {
		h.Capabilities = json.RawMessage(cap)
	}
	return h, nil
}

// UpsertHostHealth records a heartbeat. reported_at is the server receive time;
// a client-supplied clock is not trusted for liveness. Fields omitted by an old
// Agent are written as NULL so a downgrade cannot leave stale values behind.
func (db *DB) UpsertHostHealth(ctx context.Context, h HostHealth) error {
	if h.HostID == "" {
		return fmt.Errorf("host health: hostId required (fail-closed)")
	}
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_health (
			host_id, reported_at, version, last_tick_at, tick_lag_seconds,
			queue_depth, lease, current_step, last_error, probe_health,
			disk_free_bytes, sqlite_ok, clock_skew_seconds, capabilities
		) VALUES ($1, now(), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (host_id) DO UPDATE SET
			reported_at = now(),
			version = EXCLUDED.version,
			last_tick_at = EXCLUDED.last_tick_at,
			tick_lag_seconds = EXCLUDED.tick_lag_seconds,
			queue_depth = EXCLUDED.queue_depth,
			lease = EXCLUDED.lease,
			current_step = EXCLUDED.current_step,
			last_error = EXCLUDED.last_error,
			probe_health = EXCLUDED.probe_health,
			disk_free_bytes = EXCLUDED.disk_free_bytes,
			sqlite_ok = EXCLUDED.sqlite_ok,
			clock_skew_seconds = EXCLUDED.clock_skew_seconds,
			capabilities = EXCLUDED.capabilities`,
		h.HostID, nullableText(h.Version), h.LastTickAt, h.TickLagSeconds,
		h.QueueDepth, nullableText(h.Lease), nullableText(h.CurrentStep),
		nullableText(h.LastError), nullableJSON(h.ProbeHealth), h.DiskFreeBytes,
		h.SQLiteOK, h.ClockSkewSeconds, nullableJSON(h.Capabilities))
	return err
}

// GetHostHealth returns the latest health row, or found=false when none exists.
func (db *DB) GetHostHealth(ctx context.Context, hostID string) (HostHealth, bool, error) {
	h, err := scanHostHealth(db.Pool.QueryRow(ctx,
		`SELECT `+hostHealthSelect+` FROM rm.host_health WHERE host_id = $1`, hostID))
	if errors.Is(err, pgx.ErrNoRows) {
		return HostHealth{}, false, nil
	}
	if err != nil {
		return HostHealth{}, false, err
	}
	return h, true, nil
}

// ListHostHealth returns every health row. The fleet snapshot reads it once per
// rebuild; it never writes (I4). A missing table (rollback before migration 020)
// degrades to an empty projection: every host reads `unknown` liveness instead
// of taking the whole fleet view down.
func (db *DB) ListHostHealth(ctx context.Context) (map[string]HostHealth, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+hostHealthSelect+` FROM rm.host_health`)
	if err != nil {
		if isUndefinedTable(err) {
			healthTableMissingLog.Do(func() {
				log.Printf("rm.host_health is missing (SQLSTATE 42P01); fleet liveness degrades to unknown until migration 020 is applied")
			})
			return map[string]HostHealth{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := map[string]HostHealth{}
	for rows.Next() {
		h, err := scanHostHealth(rows)
		if err != nil {
			return nil, err
		}
		out[h.HostID] = h
	}
	return out, rows.Err()
}

var healthTableMissingLog sync.Once

// TouchHostDue records Agent /due activity for liveness at most once per
// interval. The Engine throttles in memory before calling this, so the
// conditional statement is not on the steady /due path; when it does run, the
// WHERE clause keeps a multi-instance race from writing more than once per
// interval per host.
func (db *DB) TouchHostDue(ctx context.Context, hostID string, interval time.Duration) error {
	if hostID == "" {
		return fmt.Errorf("host due touch: hostId required (fail-closed)")
	}
	if interval <= 0 {
		interval = time.Minute
	}
	seconds := int(interval / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_health (host_id, last_due_at) VALUES ($1, now())
		ON CONFLICT (host_id) DO UPDATE SET last_due_at = now()
		WHERE rm.host_health.last_due_at IS NULL
		   OR rm.host_health.last_due_at < now() - make_interval(secs => $2)`,
		hostID, seconds)
	return err
}

// SetJobProgress stores a step-level progress update. It is idempotent
// last-write-wins and only applies to a non-terminal job: progress arriving
// after a terminal transition is acknowledged but ignored, so a late packet
// cannot reopen a finished row. A missing job is an error (fail-closed).
func (db *DB) SetJobProgress(ctx context.Context, hostID, jobID string, stepIndex, stepTotal int, label string, pct *int) error {
	if stepIndex < 1 || stepTotal < 1 || stepIndex > stepTotal {
		return fmt.Errorf("progress: stepIndex %d must be within 1..%d (fail-closed)", stepIndex, stepTotal)
	}
	if pct != nil && (*pct < 0 || *pct > 100) {
		return fmt.Errorf("progress: pct %d must be within 0..100 (fail-closed)", *pct)
	}
	ct, err := db.Pool.Exec(ctx, `
		UPDATE rm.install_job
		SET progress_step_index = $1, progress_step_total = $2,
		    progress_label = $3, progress_pct = $4, last_progress_at = now()
		WHERE job_id = $5 AND host_id = $6 AND state NOT IN `+terminalJobStates,
		stepIndex, stepTotal, nullableText(label), pct, jobID, hostID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() > 0 {
		return nil
	}
	// Distinguish "terminal job" (idempotent no-op) from "unknown job" (404/400).
	var state string
	if err := db.Pool.QueryRow(ctx, `
		SELECT state FROM rm.install_job WHERE job_id = $1 AND host_id = $2`, jobID, hostID).Scan(&state); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("job not found")
		}
		return err
	}
	return nil
}

// JobCompensation is the bounded recovery evidence a failed step reports.
type JobCompensation struct {
	Status      string
	EvidenceURI string
}

// TransitionJobWithCompensation is TransitionJobWithDetail plus the O6
// compensation evidence columns. A nil compensation keeps the previous values.
func (db *DB) TransitionJobWithCompensation(ctx context.Context, hostID string, jobID, transitionID uuid.UUID, toState string, exitCode *int, rebootPending bool, errMsg *string, comp *JobCompensation) error {
	return db.transitionJob(ctx, hostID, jobID, transitionID, toState, exitCode, rebootPending, errMsg, comp)
}

// transitionJob is the single writer behind TransitionJobWithDetail and
// TransitionJobWithCompensation.
func (db *DB) transitionJob(ctx context.Context, hostID string, jobID, transitionID uuid.UUID, toState string, exitCode *int, rebootPending bool, errMsg *string, comp *JobCompensation) error {
	switch toState {
	case "pending-confirm", "queued", "installing", "succeeded", "failed", "cancelled":
	default:
		return fmt.Errorf("invalid install job state %q", toState)
	}
	var existing *uuid.UUID
	err := db.Pool.QueryRow(ctx, `SELECT transition_id FROM rm.install_job WHERE job_id=$1`, jobID).Scan(&existing)
	if err == nil && existing != nil && *existing == transitionID {
		return nil // idempotent
	}
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = db.Pool.Exec(ctx, `
			INSERT INTO rm.install_job (job_id, host_id, entry_id, rev, state, transition_id, last_exit_code, reboot_pending, error_message)
			VALUES ($1,$2,'',0,$3,$4,$5,$6,$7)`, jobID, hostID, toState, transitionID, exitCode, rebootPending, errMsg)
		return err
	}
	if err != nil {
		return err
	}
	if comp != nil && comp.Status != "" {
		if _, err := db.Pool.Exec(ctx, `
			UPDATE rm.install_job
			SET compensation_status=$1, compensation_evidence_uri=$2, compensation_at=now()
			WHERE job_id=$3 AND host_id=$4`,
			comp.Status, nullableText(comp.EvidenceURI), jobID, hostID); err != nil {
			return err
		}
	}
	// If retrying (toState == 'queued'), clear previous error/exit and progress
	// from the previous attempt. Compensation evidence stays for audit.
	if toState == "queued" && errMsg == nil && exitCode == nil {
		_, err = db.Pool.Exec(ctx, `
			UPDATE rm.install_job
			SET state=$1, transition_id=$2, last_exit_code=NULL, error_message=NULL,
			    reboot_pending=$3, progress_step_index=NULL, progress_step_total=NULL,
			    progress_label=NULL, progress_pct=NULL, last_progress_at=NULL, updated_at=now()
			WHERE job_id=$4 AND host_id=$5`,
			toState, transitionID, rebootPending, jobID, hostID)
		return err
	}
	_, err = db.Pool.Exec(ctx, `
		UPDATE rm.install_job
		SET state=$1, transition_id=$2, last_exit_code=$3, reboot_pending=$4,
		    error_message=COALESCE($5, error_message), updated_at=now()
		WHERE job_id=$6 AND host_id=$7`,
		toState, transitionID, exitCode, rebootPending, errMsg, jobID, hostID)
	return err
}
