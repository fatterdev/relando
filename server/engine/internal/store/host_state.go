package store

// Host state projection and transition ledger (O3).
//
// rm.host_state_current is the latest projected Fleet state per host and the
// durable source of `stateSince` for the per-request Fleet projection. The
// fleet pass only reads it (I4). rm.host_state_transition is the append-only
// ledger behind release flow, the daily history, and regression/re-entry.
//
// The writer is deliberately not a classifier: it persists the exact
// fleetRowState vocabulary and precedence computed by the caller. The store
// keeps no second state list (the migration keeps no CHECK on the state
// columns) so a future Fleet state cannot silently drift from a copy here.
//
// The projection is not a heartbeat. A call with the same state, release,
// reason, and plan digest writes nothing; `updated_at` records the last write,
// not the last observation.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Writer-side provenance for a projection observation. The set is closed and
// checked in SQL; it is not a product state vocabulary.
const (
	HostProjectionSourceDue      = "due"
	HostProjectionSourceReport   = "report"
	HostProjectionSourceBackfill = "backfill"
)

const (
	// DefaultHostTransitionLimit is the API default for one host's timeline.
	DefaultHostTransitionLimit = 50
	// MaxHostTransitionLimit caps one host's timeline regardless of request.
	MaxHostTransitionLimit = 200
	// DefaultReleaseFlowDays is the API default for the release flow window.
	DefaultReleaseFlowDays = 14
	// MaxReleaseFlowDays caps the release flow window (spec §6.3: 1..90).
	MaxReleaseFlowDays = 90
)

// hostStateLockNamespace is the int4 namespace of the per-host transaction
// advisory lock: ASCII "RELH". The two-int form keeps this lock out of the
// single-bigint keys used by catalog revision seeding and admission.
const hostStateLockNamespace int32 = 0x52454c48

// HostProjectionInput is one observation of a host's projected Fleet state.
//
// At is the caller's clock reading for this observation (an injectable clock;
// the store never reads the wall clock for a decision). It is the transition
// time and the new `since` when the state changes. Source records which
// per-host path produced the observation.
type HostProjectionInput struct {
	HostID     string
	ReleaseID  string
	State      string
	Reason     string
	PlanDigest string
	Source     string
	At         time.Time
}

// validate fails closed on input the store cannot persist meaningfully. State
// is intentionally not checked against a list: the Fleet projection owns the
// vocabulary and a copy here would be a second classifier.
func (in HostProjectionInput) validate() error {
	if in.HostID == "" {
		return fmt.Errorf("host projection: hostId required (fail-closed)")
	}
	if in.State == "" {
		return fmt.Errorf("host projection: state required (fail-closed)")
	}
	if in.At.IsZero() {
		return fmt.Errorf("host projection: observation time required (injectable clock; fail-closed)")
	}
	switch in.Source {
	case HostProjectionSourceDue, HostProjectionSourceReport, HostProjectionSourceBackfill:
	default:
		return fmt.Errorf("host projection: unknown source %q (want due|report|backfill)", in.Source)
	}
	return nil
}

// HostStateCurrent is the latest persisted projection for one host.
type HostStateCurrent struct {
	HostID    string
	ReleaseID string
	State     string
	Reason    string
	Since     time.Time
}

// HostStateTransition is one recorded state change. ReleaseID is the release
// the host moved into (or stayed in); FromState/ToState are the exact Fleet
// projection states.
type HostStateTransition struct {
	ID         int64
	HostID     string
	ReleaseID  string
	FromState  string
	ToState    string
	At         time.Time
	Reason     string
	PlanDigest string
	Source     string
}

// ReleaseFlowDay is one UTC reporting day of release flow. The daily fields
// count distinct hosts: Entered is a host's first recorded transition for the
// release, Satisfied/Failed are hosts that entered that state, and Reentered is
// the spec's regression (satisfied -> non-satisfied) count.
type ReleaseFlowDay struct {
	Day       time.Time
	Entered   int
	Satisfied int
	Failed    int
	Reentered int
}

// ReleaseRegression is one satisfied -> non-satisfied transition.
type ReleaseRegression struct {
	HostID    string
	At        time.Time
	FromState string
	ToState   string
	Reason    string
}

// ReleaseFlow is the release-scoped flow projection. Stock counts the current
// projection by state (only states actually present); Flow is a dense,
// chronological series of exactly the requested days (zero-filled); Regressions
// is newest-first. From is inclusive and To is exclusive, both UTC midnight.
type ReleaseFlow struct {
	ReleaseID   string
	From        time.Time
	To          time.Time
	Stock       map[string]int
	Flow        []ReleaseFlowDay
	Regressions []ReleaseRegression
}

// RecordHostProjection persists one projected Fleet state for a host and
// returns whether it recorded a transition.
//
// Semantics (spec §6.1-6.3, D4):
//   - the first observation inserts rm.host_state_current with since=At and
//     writes no transition (there is no previous projected state to change
//     from; the flow stock covers hosts that never moved);
//   - a state change updates the projection (since=At) and appends exactly one
//     transition from the previous state;
//   - a release change with the same state updates release_id/reason/digest and
//     keeps since, but writes no transition;
//   - a reason/plan-digest-only change updates reason/plan_digest/updated_at
//     and writes no transition;
//   - an unchanged projection writes nothing at all (updated_at is not a
//     heartbeat), so the steady /due path is free of writes.
//
// Concurrency: a transaction-scoped advisory lock keyed by host_id serializes
// every writer for the host. A row lock alone cannot cover the first
// observation (there is no row to lock), and an optimistic CAS retry loop adds
// latency and code to a path that writes only on a change. The advisory lock
// is released on commit/rollback and cannot leak; a hash collision only
// serializes two unrelated hosts. The read-decide-write sequence is therefore
// atomic and a retry of the same observation is a no-op (it reads the committed
// projection), so two concurrent calls cannot duplicate a transition.
//
// An observation whose At predates the last persisted write is a no-op: a
// stale /due evaluation must not regress a newer projection. The watermark is
// the last write, not the last observation (a no-op does not advance it), which
// keeps the steady path bounded.
func (db *DB) RecordHostProjection(ctx context.Context, in HostProjectionInput) (bool, error) {
	if err := in.validate(); err != nil {
		return false, err
	}
	at := in.At.UTC()

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock($1, hashtext($2))`,
		hostStateLockNamespace, in.HostID); err != nil {
		return false, fmt.Errorf("host projection: lock host: %w", err)
	}

	var (
		prevState, prevRelease, prevReason, prevDigest string
		prevUpdatedAt                                  time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT state, COALESCE(release_id,''), COALESCE(reason,''),
		       COALESCE(plan_digest,''), updated_at
		FROM rm.host_state_current
		WHERE host_id = $1`, in.HostID).
		Scan(&prevState, &prevRelease, &prevReason, &prevDigest, &prevUpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.host_state_current
				(host_id, release_id, state, reason, since, plan_digest, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $5)`,
			in.HostID, nullableText(in.ReleaseID), in.State, nullableText(in.Reason),
			at, nullableText(in.PlanDigest)); err != nil {
			return false, fmt.Errorf("host projection: insert current: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("host projection: read current: %w", err)
	}

	if at.Before(prevUpdatedAt) {
		// Stale observation: do not regress a newer projection or its reason.
		// The deferred rollback releases the advisory lock.
		return false, nil
	}

	stateChanged := prevState != in.State
	releaseChanged := prevRelease != in.ReleaseID
	metadataChanged := prevReason != in.Reason || prevDigest != in.PlanDigest

	if !stateChanged && !releaseChanged && !metadataChanged {
		// Steady state: no write at all.
		return false, nil
	}

	if !stateChanged {
		// Reason/digest-only change or release re-attribution: update in place.
		// `since` is the time the current state was entered and the state did
		// not change, so it stays.
		if _, err := tx.Exec(ctx, `
			UPDATE rm.host_state_current
			SET release_id = $2, reason = $3, plan_digest = $4, updated_at = $5
			WHERE host_id = $1`,
			in.HostID, nullableText(in.ReleaseID), nullableText(in.Reason),
			nullableText(in.PlanDigest), at); err != nil {
			return false, fmt.Errorf("host projection: update current: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}

	// State change: one projection update and exactly one transition append.
	if _, err := tx.Exec(ctx, `
		UPDATE rm.host_state_current
		SET release_id = $2, state = $3, reason = $4, since = $5,
		    plan_digest = $6, updated_at = $5
		WHERE host_id = $1`,
		in.HostID, nullableText(in.ReleaseID), in.State, nullableText(in.Reason),
		at, nullableText(in.PlanDigest)); err != nil {
		return false, fmt.Errorf("host projection: update current: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.host_state_transition
			(host_id, release_id, from_state, to_state, at, reason, plan_digest, source)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		in.HostID, nullableText(in.ReleaseID), prevState, in.State, at,
		nullableText(in.Reason), nullableText(in.PlanDigest), in.Source); err != nil {
		return false, fmt.Errorf("host projection: insert transition: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// LatestTerminalJob returns the most recent terminal install job for one host.
// The O3 projection writer needs the same terminal summary the Fleet pass reads
// in bulk: `failed` is a projection state only while the latest terminal job is
// a failure that the current plan has not superseded.
func (db *DB) LatestTerminalJob(ctx context.Context, hostID string) (TerminalJobSummary, bool, error) {
	if hostID == "" {
		return TerminalJobSummary{}, false, fmt.Errorf("latest terminal job: hostId required (fail-closed)")
	}
	var ts TerminalJobSummary
	err := db.Pool.QueryRow(ctx, `
		SELECT entry_id, rev, state, last_exit_code, COALESCE(error_message,''), updated_at,
		       COALESCE(compensation_status,''), COALESCE(compensation_evidence_uri,'')
		FROM rm.install_job
		WHERE host_id=$1 AND state IN `+terminalJobStates+`
		ORDER BY updated_at DESC, job_id DESC
		LIMIT 1`, hostID).
		Scan(&ts.EntryID, &ts.Rev, &ts.State, &ts.ExitCode, &ts.ErrorMessage, &ts.UpdatedAt,
			&ts.CompensationStatus, &ts.CompensationEvidenceURI)
	if errors.Is(err, pgx.ErrNoRows) {
		return TerminalJobSummary{}, false, nil
	}
	if err != nil {
		return TerminalJobSummary{}, false, err
	}
	ts.UpdatedAt = ts.UpdatedAt.UTC()
	return ts, true, nil
}

// BulkHostStateCurrent returns the latest projection for every host that has
// one. The fleet pass reads it once per snapshot rebuild and never writes (I4).
// A missing table (rollback before migration 018) degrades to an empty
// projection: Fleet state age falls back to the existing signals instead of
// taking the whole fleet view down.
func (db *DB) BulkHostStateCurrent(ctx context.Context) (map[string]HostStateCurrent, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, COALESCE(release_id,''), state, COALESCE(reason,''), since
		FROM rm.host_state_current`)
	if err != nil {
		if isUndefinedTable(err) {
			hostStateTableMissingLog.Do(func() {
				log.Printf("rm.host_state_current is missing (SQLSTATE 42P01); Fleet state age degrades until migration 018 is applied")
			})
			return map[string]HostStateCurrent{}, nil
		}
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]HostStateCurrent)
	for rows.Next() {
		var h HostStateCurrent
		if err := rows.Scan(&h.HostID, &h.ReleaseID, &h.State, &h.Reason, &h.Since); err != nil {
			return nil, err
		}
		h.Since = h.Since.UTC()
		out[h.HostID] = h
	}
	return out, rows.Err()
}

var hostStateTableMissingLog sync.Once

// ListHostTransitions returns one host's transitions newest-first. limit is
// clamped to [1, MaxHostTransitionLimit]; zero/negative selects the API default
// of DefaultHostTransitionLimit.
func (db *DB) ListHostTransitions(ctx context.Context, hostID string, limit int) ([]HostStateTransition, error) {
	if hostID == "" {
		return nil, fmt.Errorf("list host transitions: hostId required (fail-closed)")
	}
	if limit <= 0 {
		limit = DefaultHostTransitionLimit
	}
	if limit > MaxHostTransitionLimit {
		limit = MaxHostTransitionLimit
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT id, host_id, COALESCE(release_id,''), from_state, to_state, at,
		       COALESCE(reason,''), COALESCE(plan_digest,''), source
		FROM rm.host_state_transition
		WHERE host_id = $1
		ORDER BY at DESC, id DESC
		LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]HostStateTransition, 0, limit)
	for rows.Next() {
		var tr HostStateTransition
		if err := rows.Scan(&tr.ID, &tr.HostID, &tr.ReleaseID, &tr.FromState,
			&tr.ToState, &tr.At, &tr.Reason, &tr.PlanDigest, &tr.Source); err != nil {
			return nil, err
		}
		tr.At = tr.At.UTC()
		out = append(out, tr)
	}
	return out, rows.Err()
}

// validateReleaseFlow fails closed on a request the store cannot answer with
// the documented window. The HTTP layer maps this to 400.
func validateReleaseFlow(releaseID string, days int, now time.Time) error {
	if releaseID == "" {
		return fmt.Errorf("release flow: releaseId required (fail-closed)")
	}
	if now.IsZero() {
		return fmt.Errorf("release flow: now required (injectable clock; fail-closed)")
	}
	if days < 1 || days > MaxReleaseFlowDays {
		return fmt.Errorf("release flow: days %d out of range 1..%d", days, MaxReleaseFlowDays)
	}
	return nil
}

// releaseFlowWindow returns the UTC day window [from, to) covering the last
// `days` calendar days ending with now's UTC day. days=1 is today only.
func releaseFlowWindow(now time.Time, days int) (from, to time.Time) {
	now = now.UTC()
	to = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	from = to.AddDate(0, 0, -days)
	return from, to
}

// utcDay normalizes an instant to UTC midnight.
func utcDay(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// isRegression is the spec's definition: satisfied -> non-satisfied. It is the
// single place the classification lives; the flow reader and its tests share it.
func isRegression(fromState, toState string) bool {
	return fromState == "satisfied" && toState != "satisfied"
}

// releaseFlowSets holds the distinct-host sets for one UTC day.
type releaseFlowSets struct {
	entered   map[string]struct{}
	satisfied map[string]struct{}
	failed    map[string]struct{}
	reentered map[string]struct{}
}

func newReleaseFlowSets() *releaseFlowSets {
	return &releaseFlowSets{
		entered:   map[string]struct{}{},
		satisfied: map[string]struct{}{},
		failed:    map[string]struct{}{},
		reentered: map[string]struct{}{},
	}
}

// fillReleaseFlowDays builds the dense, chronological series the API returns.
// Days with no transitions are present with zero counts.
func fillReleaseFlowDays(from time.Time, days int, sets map[string]*releaseFlowSets) []ReleaseFlowDay {
	out := make([]ReleaseFlowDay, 0, days)
	for i := 0; i < days; i++ {
		day := from.AddDate(0, 0, i)
		row := ReleaseFlowDay{Day: day}
		if s := sets[day.Format("2006-01-02")]; s != nil {
			row.Entered = len(s.entered)
			row.Satisfied = len(s.satisfied)
			row.Failed = len(s.failed)
			row.Reentered = len(s.reentered)
		}
		out = append(out, row)
	}
	return out
}

// ReleaseFlow returns the release-scoped stock, the dense daily flow, and the
// regression list for the last `days` UTC calendar days ending with now's UTC
// day. The store is release-agnostic: an unknown or closed release simply has
// no rows (the HTTP layer maps that to 400, consistent with `?release=`).
//
// Entered is the host's first retained transition for the release, so a host
// that was already satisfied at its first observation appears in stock but
// never "enters". Satisfied/Failed/Reentered count distinct hosts per day; a
// host that re-satisfies after a regression is counted once per day. The three
// reads share one repeatable-read snapshot so stock, flow, and regressions
// cannot disagree within a response. The first-transition lookup sees only the
// 90-day raw retention window: a host whose release entry was purged and that
// moves again inside the window is counted as entered. The daily rollup (only
// if the O3 load gate fails) is what would close that boundary.
func (db *DB) ReleaseFlow(ctx context.Context, releaseID string, days int, now time.Time) (ReleaseFlow, error) {
	if err := validateReleaseFlow(releaseID, days, now); err != nil {
		return ReleaseFlow{}, err
	}
	from, to := releaseFlowWindow(now, days)
	out := ReleaseFlow{
		ReleaseID:   releaseID,
		From:        from,
		To:          to,
		Stock:       map[string]int{},
		Flow:        make([]ReleaseFlowDay, 0, days),
		Regressions: []ReleaseRegression{},
	}

	tx, err := db.Pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return ReleaseFlow{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stockRows, err := tx.Query(ctx, `
		SELECT state, count(*)
		FROM rm.host_state_current
		WHERE release_id = $1
		GROUP BY state`, releaseID)
	if err != nil {
		return ReleaseFlow{}, err
	}
	for stockRows.Next() {
		var (
			state string
			n     int64
		)
		if err := stockRows.Scan(&state, &n); err != nil {
			stockRows.Close()
			return ReleaseFlow{}, err
		}
		out.Stock[state] = int(n)
	}
	if err := stockRows.Err(); err != nil {
		stockRows.Close()
		return ReleaseFlow{}, err
	}
	stockRows.Close()

	// The first transition per host for the release can predate the window; it
	// is what makes "entered" a rollout entry rather than window activity.
	firstAt := map[string]time.Time{}
	firstRows, err := tx.Query(ctx, `
		SELECT host_id, min(at)
		FROM rm.host_state_transition
		WHERE release_id = $1
		GROUP BY host_id`, releaseID)
	if err != nil {
		return ReleaseFlow{}, err
	}
	for firstRows.Next() {
		var (
			hostID string
			at     time.Time
		)
		if err := firstRows.Scan(&hostID, &at); err != nil {
			firstRows.Close()
			return ReleaseFlow{}, err
		}
		firstAt[hostID] = at.UTC()
	}
	if err := firstRows.Err(); err != nil {
		firstRows.Close()
		return ReleaseFlow{}, err
	}
	firstRows.Close()

	sets := map[string]*releaseFlowSets{}
	windowRows, err := tx.Query(ctx, `
		SELECT host_id, at, from_state, to_state, COALESCE(reason,'')
		FROM rm.host_state_transition
		WHERE release_id = $1 AND at >= $2 AND at < $3
		ORDER BY at DESC, id DESC`, releaseID, from, to)
	if err != nil {
		return ReleaseFlow{}, err
	}
	for windowRows.Next() {
		var (
			hostID, fromState, toState, reason string
			at                                 time.Time
		)
		if err := windowRows.Scan(&hostID, &at, &fromState, &toState, &reason); err != nil {
			windowRows.Close()
			return ReleaseFlow{}, err
		}
		at = at.UTC()
		key := utcDay(at).Format("2006-01-02")
		s := sets[key]
		if s == nil {
			s = newReleaseFlowSets()
			sets[key] = s
		}
		if first, ok := firstAt[hostID]; ok && at.Equal(first) {
			s.entered[hostID] = struct{}{}
		}
		switch toState {
		case "satisfied":
			s.satisfied[hostID] = struct{}{}
		case "failed":
			s.failed[hostID] = struct{}{}
		}
		if isRegression(fromState, toState) {
			s.reentered[hostID] = struct{}{}
			out.Regressions = append(out.Regressions, ReleaseRegression{
				HostID:    hostID,
				At:        at,
				FromState: fromState,
				ToState:   toState,
				Reason:    reason,
			})
		}
	}
	if err := windowRows.Err(); err != nil {
		windowRows.Close()
		return ReleaseFlow{}, err
	}
	windowRows.Close()

	if err := tx.Commit(ctx); err != nil {
		return ReleaseFlow{}, err
	}
	out.Flow = fillReleaseFlowDays(from, days, sets)
	return out, nil
}
