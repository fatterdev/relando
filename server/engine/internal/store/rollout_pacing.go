package store

// O4 rollout pacing state.
//
// rm.rollout_start records the first installing transition for one
// (host, release); the primary key makes the write idempotent and retries never
// consume the day/hour budget. rm.host_retry is the latest-only retry
// projection (attempts + fixed-delay next eligible time). rm.host_override is
// the explicit operator override; expired rows are ignored by admission and
// kept for retention (expiry + 90 days).
//
// This file is persistence only. The pure admission decision lives in
// internal/pacing; the later integration stage calls these methods from the
// transition/admission path and audits operator actions at the HTTP boundary.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RolloutStart is the first installing transition for one (host, release).
// JobID is nil when the start was recorded without a job.
type RolloutStart struct {
	HostID    string
	ReleaseID string
	StartedAt time.Time
	JobID     *uuid.UUID
}

// HostRetry is the latest retry projection for one (host, release). Attempts is
// the number of failed attempts already recorded; NextEligibleAt is the fixed
// delay schedule computed by the Engine from last_failed_at + retryBackoff.
type HostRetry struct {
	HostID         string
	ReleaseID      string
	Attempts       int
	LastFailedAt   *time.Time
	NextEligibleAt *time.Time
	LastJobID      *uuid.UUID
}

// HostOverride is one operator override row. CreatedAt is server time and is
// ignored on write (UpsertHostOverride stamps now()). A nil ExpiresAt means the
// override has no expiry. ListHostOverrides returns expired rows too;
// GetActiveOverride and ListActiveOverridesForRelease apply expiry.
type HostOverride struct {
	HostID    string
	ReleaseID string
	Kind      string
	Reason    string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt *time.Time
}

// PacingOverride projects the persisted row into the pure pacer input. The
// pacer re-checks expiry so a stale row can never bypass a gate.
func (o HostOverride) PacingOverride() pacing.Override {
	return pacing.Override{
		Kind:      o.Kind,
		Reason:    o.Reason,
		CreatedBy: o.CreatedBy,
		CreatedAt: o.CreatedAt,
		ExpiresAt: o.ExpiresAt,
	}
}

// PacingSnapshot is the read-only state the later pacing gauge needs. It is
// deliberately composable: the HTTP layer maps these fields to its response and
// can count backoff/deferred hosts from the raw retry rows and fleet decisions;
// no HTTP shape is invented here.
type PacingSnapshot struct {
	ReleaseID      string
	Now            time.Time
	Policy         policy.ReleasePolicy
	StartsToday    int
	StartsThisHour int
	// NextWindowAt is the first instant the day/hour budget admits another
	// start, or nil when no cap is exhausted.
	NextWindowAt *time.Time
	Retries      []HostRetry
	// Overrides contains active (unexpired) overrides only.
	Overrides []HostOverride
}

// RecordRolloutStart records the first installing transition for a host and
// release. It is idempotent on (host_id, release_id): a duplicate call does not
// overwrite the first start and returns inserted=false. jobID may be uuid.Nil,
// which is stored as NULL.
func (db *DB) RecordRolloutStart(ctx context.Context, hostID, releaseID string, at time.Time, jobID uuid.UUID) (bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return false, fmt.Errorf("record rollout start: hostId and releaseId required (fail-closed)")
	}
	if at.IsZero() {
		return false, fmt.Errorf("record rollout start: startedAt required (fail-closed)")
	}
	ct, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.rollout_start (host_id, release_id, started_at, job_id)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (host_id, release_id) DO NOTHING`,
		hostID, releaseID, at.UTC(), nullableUUID(jobID))
	if err != nil {
		return false, fmt.Errorf("record rollout start %s/%s: %w", hostID, releaseID, err)
	}
	return ct.RowsAffected() > 0, nil
}

// GetRolloutStart returns the recorded first start, or found=false.
func (db *DB) GetRolloutStart(ctx context.Context, hostID, releaseID string) (RolloutStart, bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return RolloutStart{}, false, fmt.Errorf("get rollout start: hostId and releaseId required (fail-closed)")
	}
	var s RolloutStart
	err := db.Pool.QueryRow(ctx, `
		SELECT host_id, release_id, started_at, job_id
		FROM rm.rollout_start
		WHERE host_id=$1 AND release_id=$2`, hostID, releaseID).
		Scan(&s.HostID, &s.ReleaseID, &s.StartedAt, &s.JobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RolloutStart{}, false, nil
	}
	if err != nil {
		return RolloutStart{}, false, fmt.Errorf("get rollout start %s/%s: %w", hostID, releaseID, err)
	}
	s.StartedAt = s.StartedAt.UTC()
	return s, true, nil
}

// CountStartsForRelease counts starts in the closed interval [from, to]. Use it
// for the UTC reporting day (pacing.DayBounds).
func (db *DB) CountStartsForRelease(ctx context.Context, releaseID string, from, to time.Time) (int, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return 0, fmt.Errorf("count rollout starts: releaseId required (fail-closed)")
	}
	if from.IsZero() || to.IsZero() {
		return 0, fmt.Errorf("count rollout starts: from and to required (fail-closed)")
	}
	if from.After(to) {
		return 0, fmt.Errorf("count rollout starts: from after to (fail-closed)")
	}
	var n int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.rollout_start
		WHERE release_id=$1 AND started_at >= $2 AND started_at <= $3`,
		releaseID, from.UTC(), to.UTC()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count rollout starts for release %s: %w", releaseID, err)
	}
	return n, nil
}

// CountStartsForReleaseSince counts starts in the left-open interval (after,
// to]. Use it for the trailing 60 minutes (pacing.HourBounds): a start exactly
// 60 minutes old has left the window.
func (db *DB) CountStartsForReleaseSince(ctx context.Context, releaseID string, after, to time.Time) (int, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return 0, fmt.Errorf("count rollout starts: releaseId required (fail-closed)")
	}
	if after.IsZero() || to.IsZero() {
		return 0, fmt.Errorf("count rollout starts: after and to required (fail-closed)")
	}
	if after.After(to) {
		return 0, fmt.Errorf("count rollout starts: after is later than to (fail-closed)")
	}
	var n int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.rollout_start
		WHERE release_id=$1 AND started_at > $2 AND started_at <= $3`,
		releaseID, after.UTC(), to.UTC()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count rollout starts for release %s: %w", releaseID, err)
	}
	return n, nil
}

// ListStartsForReleaseSince returns starts in (after, to], oldest first. It is
// the raw input for the trailing-hour next-window calculation.
func (db *DB) ListStartsForReleaseSince(ctx context.Context, releaseID string, after, to time.Time) ([]RolloutStart, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return nil, fmt.Errorf("list rollout starts: releaseId required (fail-closed)")
	}
	if after.IsZero() || to.IsZero() {
		return nil, fmt.Errorf("list rollout starts: after and to required (fail-closed)")
	}
	if after.After(to) {
		return nil, fmt.Errorf("list rollout starts: after is later than to (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, release_id, started_at, job_id
		FROM rm.rollout_start
		WHERE release_id=$1 AND started_at > $2 AND started_at <= $3
		ORDER BY started_at, host_id`, releaseID, after.UTC(), to.UTC())
	if err != nil {
		return nil, fmt.Errorf("list rollout starts for release %s: %w", releaseID, err)
	}
	defer rows.Close()
	out := []RolloutStart{}
	for rows.Next() {
		var s RolloutStart
		if err := rows.Scan(&s.HostID, &s.ReleaseID, &s.StartedAt, &s.JobID); err != nil {
			return nil, fmt.Errorf("scan rollout start for release %s: %w", releaseID, err)
		}
		s.StartedAt = s.StartedAt.UTC()
		out = append(out, s)
	}
	return out, rows.Err()
}

// RecordRetryFailure records one failed attempt and returns the new attempt
// count. It is an atomic upsert: concurrent reports serialize and every call
// increments. The caller must call it once per terminal failure (deduplicate a
// repeated report at the transition layer); nextEligibleAt must not precede the
// failure instant. jobID may be uuid.Nil.
func (db *DB) RecordRetryFailure(ctx context.Context, hostID, releaseID string, at time.Time, jobID uuid.UUID, nextEligibleAt time.Time) (int, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return 0, fmt.Errorf("record retry failure: hostId and releaseId required (fail-closed)")
	}
	if at.IsZero() || nextEligibleAt.IsZero() {
		return 0, fmt.Errorf("record retry failure: failedAt and nextEligibleAt required (fail-closed)")
	}
	at = at.UTC()
	nextEligibleAt = nextEligibleAt.UTC()
	if nextEligibleAt.Before(at) {
		return 0, fmt.Errorf("record retry failure: nextEligibleAt %s is before failedAt %s (fail-closed)", nextEligibleAt, at)
	}
	var attempts int
	if err := db.Pool.QueryRow(ctx, `
		INSERT INTO rm.host_retry (host_id, release_id, attempts, last_failed_at, next_eligible_at, last_job_id)
		VALUES ($1,$2,1,$3,$4,$5)
		ON CONFLICT (host_id, release_id) DO UPDATE SET
			attempts = rm.host_retry.attempts + 1,
			last_failed_at = EXCLUDED.last_failed_at,
			next_eligible_at = EXCLUDED.next_eligible_at,
			last_job_id = EXCLUDED.last_job_id
		RETURNING attempts`,
		hostID, releaseID, at, nextEligibleAt, nullableUUID(jobID)).Scan(&attempts); err != nil {
		return 0, fmt.Errorf("record retry failure %s/%s: %w", hostID, releaseID, err)
	}
	return attempts, nil
}

// GetRetryState returns the latest retry projection, or found=false.
func (db *DB) GetRetryState(ctx context.Context, hostID, releaseID string) (HostRetry, bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return HostRetry{}, false, fmt.Errorf("get retry state: hostId and releaseId required (fail-closed)")
	}
	var r HostRetry
	err := db.Pool.QueryRow(ctx, `
		SELECT host_id, release_id, attempts, last_failed_at, next_eligible_at, last_job_id
		FROM rm.host_retry
		WHERE host_id=$1 AND release_id=$2`, hostID, releaseID).
		Scan(&r.HostID, &r.ReleaseID, &r.Attempts, &r.LastFailedAt, &r.NextEligibleAt, &r.LastJobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostRetry{}, false, nil
	}
	if err != nil {
		return HostRetry{}, false, fmt.Errorf("get retry state %s/%s: %w", hostID, releaseID, err)
	}
	r.LastFailedAt = utcPtr(r.LastFailedAt)
	r.NextEligibleAt = utcPtr(r.NextEligibleAt)
	return r, true, nil
}

// ResetRetryState clears the retry projection for an explicit manual retry, so
// the host starts a fresh maxAttempts budget. It returns whether a row existed.
func (db *DB) ResetRetryState(ctx context.Context, hostID, releaseID string) (bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return false, fmt.Errorf("reset retry state: hostId and releaseId required (fail-closed)")
	}
	ct, err := db.Pool.Exec(ctx, `DELETE FROM rm.host_retry WHERE host_id=$1 AND release_id=$2`, hostID, releaseID)
	if err != nil {
		return false, fmt.Errorf("reset retry state %s/%s: %w", hostID, releaseID, err)
	}
	return ct.RowsAffected() > 0, nil
}

// ListHostRetries returns every retry row for a release, ordered by host. The
// pacing gauge counts active backoffs from this raw projection.
func (db *DB) ListHostRetries(ctx context.Context, releaseID string) ([]HostRetry, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return nil, fmt.Errorf("list retry state: releaseId required (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, release_id, attempts, last_failed_at, next_eligible_at, last_job_id
		FROM rm.host_retry
		WHERE release_id=$1
		ORDER BY host_id`, releaseID)
	if err != nil {
		return nil, fmt.Errorf("list retry state for release %s: %w", releaseID, err)
	}
	defer rows.Close()
	out := []HostRetry{}
	for rows.Next() {
		var r HostRetry
		if err := rows.Scan(&r.HostID, &r.ReleaseID, &r.Attempts, &r.LastFailedAt, &r.NextEligibleAt, &r.LastJobID); err != nil {
			return nil, fmt.Errorf("scan retry state for release %s: %w", releaseID, err)
		}
		r.LastFailedAt = utcPtr(r.LastFailedAt)
		r.NextEligibleAt = utcPtr(r.NextEligibleAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertHostOverride stores an operator override. The primary key is
// (host, release, kind), so re-storing the same kind replaces its reason,
// creator, creation time and expiry. A nil ExpiresAt means no expiry; an
// already-expired expiry is accepted but ignored by admission. The caller
// audits the operator intent at the HTTP boundary; CreatedBy is the
// server-derived actor stored on the row.
func (db *DB) UpsertHostOverride(ctx context.Context, o HostOverride) error {
	o.HostID = strings.TrimSpace(o.HostID)
	o.ReleaseID = normalizePacingReleaseID(o.ReleaseID)
	if o.HostID == "" || o.ReleaseID == "" {
		return fmt.Errorf("host override: hostId and releaseId required (fail-closed)")
	}
	if !pacing.ValidOverrideKind(o.Kind) {
		return fmt.Errorf("host override: invalid kind %q (want pacing|backoff|fleetCap|canary)", o.Kind)
	}
	if strings.TrimSpace(o.Reason) == "" {
		return fmt.Errorf("host override: reason required (fail-closed)")
	}
	if strings.TrimSpace(o.CreatedBy) == "" {
		return fmt.Errorf("host override: createdBy required (fail-closed)")
	}
	if o.ExpiresAt != nil {
		if o.ExpiresAt.IsZero() {
			return fmt.Errorf("host override: expiresAt must be null or a timestamp (fail-closed)")
		}
		exp := o.ExpiresAt.UTC()
		o.ExpiresAt = &exp
	}
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_override (host_id, release_id, kind, reason, created_by, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,now(),$6)
		ON CONFLICT (host_id, release_id, kind) DO UPDATE SET
			reason = EXCLUDED.reason,
			created_by = EXCLUDED.created_by,
			created_at = now(),
			expires_at = EXCLUDED.expires_at`,
		o.HostID, o.ReleaseID, o.Kind, o.Reason, o.CreatedBy, o.ExpiresAt); err != nil {
		return fmt.Errorf("upsert host override %s/%s/%s: %w", o.HostID, o.ReleaseID, o.Kind, err)
	}
	return nil
}

// DeleteHostOverride removes one override kind. It returns whether a row was
// deleted; a missing row is not an error (idempotent operator action).
func (db *DB) DeleteHostOverride(ctx context.Context, hostID, releaseID, kind string) (bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return false, fmt.Errorf("delete host override: hostId and releaseId required (fail-closed)")
	}
	if !pacing.ValidOverrideKind(kind) {
		return false, fmt.Errorf("delete host override: invalid kind %q (want pacing|backoff|fleetCap|canary)", kind)
	}
	ct, err := db.Pool.Exec(ctx, `
		DELETE FROM rm.host_override
		WHERE host_id=$1 AND release_id=$2 AND kind=$3`, hostID, releaseID, kind)
	if err != nil {
		return false, fmt.Errorf("delete host override %s/%s/%s: %w", hostID, releaseID, kind, err)
	}
	return ct.RowsAffected() > 0, nil
}

// ListHostOverrides returns every override row for a host, including expired
// rows (diagnosis/history). Active admission must use GetActiveOverride or
// ListActiveOverridesForRelease.
func (db *DB) ListHostOverrides(ctx context.Context, hostID string) ([]HostOverride, error) {
	hostID = strings.TrimSpace(hostID)
	if hostID == "" {
		return nil, fmt.Errorf("list host overrides: hostId required (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, release_id, kind, reason, created_by, created_at, expires_at
		FROM rm.host_override
		WHERE host_id=$1
		ORDER BY release_id, kind`, hostID)
	if err != nil {
		return nil, fmt.Errorf("list host overrides %s: %w", hostID, err)
	}
	defer rows.Close()
	out := []HostOverride{}
	for rows.Next() {
		o, err := scanHostOverride(rows)
		if err != nil {
			return nil, fmt.Errorf("scan host override %s: %w", hostID, err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetActiveOverride returns the unexpired override for a host/release. When
// kind is empty it returns the most recently created active override of any
// kind, which is the row admission feeds to the pacer. An expired row is
// ignored, never deleted, on this read path.
func (db *DB) GetActiveOverride(ctx context.Context, hostID, releaseID, kind string, now time.Time) (HostOverride, bool, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return HostOverride{}, false, fmt.Errorf("get active override: hostId and releaseId required (fail-closed)")
	}
	if kind != "" && !pacing.ValidOverrideKind(kind) {
		return HostOverride{}, false, fmt.Errorf("get active override: invalid kind %q (want pacing|backoff|fleetCap|canary)", kind)
	}
	if now.IsZero() {
		return HostOverride{}, false, fmt.Errorf("get active override: now required (fail-closed)")
	}
	q := `SELECT host_id, release_id, kind, reason, created_by, created_at, expires_at
		FROM rm.host_override
		WHERE host_id=$1 AND release_id=$2 AND (expires_at IS NULL OR expires_at > $3)`
	args := []any{hostID, releaseID, now.UTC()}
	if kind != "" {
		q += ` AND kind=$4`
		args = append(args, kind)
	}
	q += ` ORDER BY created_at DESC, kind LIMIT 1`
	o, err := scanHostOverride(db.Pool.QueryRow(ctx, q, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return HostOverride{}, false, nil
	}
	if err != nil {
		return HostOverride{}, false, fmt.Errorf("get active override %s/%s: %w", hostID, releaseID, err)
	}
	return o, true, nil
}

// ListActiveOverridesForRelease returns unexpired overrides for a release,
// ordered by host and kind. Expired rows are excluded.
func (db *DB) ListActiveOverridesForRelease(ctx context.Context, releaseID string, now time.Time) ([]HostOverride, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return nil, fmt.Errorf("list active overrides: releaseId required (fail-closed)")
	}
	if now.IsZero() {
		return nil, fmt.Errorf("list active overrides: now required (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, release_id, kind, reason, created_by, created_at, expires_at
		FROM rm.host_override
		WHERE release_id=$1 AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY host_id, kind`, releaseID, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("list active overrides for release %s: %w", releaseID, err)
	}
	defer rows.Close()
	out := []HostOverride{}
	for rows.Next() {
		o, err := scanHostOverride(rows)
		if err != nil {
			return nil, fmt.Errorf("scan active override for release %s: %w", releaseID, err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// PacingSnapshot reads the release policy, the day/hour start counts, the
// next pacing window, and the raw retry/override rows. It performs no writes.
// The release must exist; a missing release is ErrNotFound. A stored policy
// that no longer validates fails closed with an error rather than silently
// admitting.
func (db *DB) PacingSnapshot(ctx context.Context, releaseID string, now time.Time) (PacingSnapshot, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return PacingSnapshot{}, fmt.Errorf("pacing snapshot: releaseId required (fail-closed)")
	}
	if now.IsZero() {
		return PacingSnapshot{}, fmt.Errorf("pacing snapshot: now required (fail-closed)")
	}
	now = now.UTC()

	var raw json.RawMessage
	err := db.Pool.QueryRow(ctx, `
		SELECT policy_doc FROM rm.release WHERE release_id=$1::uuid`, releaseID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return PacingSnapshot{}, fmt.Errorf("%w: release %s", ErrNotFound, releaseID)
	}
	if err != nil {
		return PacingSnapshot{}, fmt.Errorf("pacing snapshot release %s: %w", releaseID, err)
	}
	pol, err := policy.ParseReleasePolicy(raw)
	if err != nil {
		return PacingSnapshot{}, fmt.Errorf("pacing snapshot release %s policy: %w", releaseID, err)
	}

	dayFrom, dayTo := pacing.DayBounds(now)
	startsToday, err := db.CountStartsForRelease(ctx, releaseID, dayFrom, dayTo)
	if err != nil {
		return PacingSnapshot{}, err
	}
	hourFrom, hourTo := pacing.HourBounds(now)
	hourStarts, err := db.ListStartsForReleaseSince(ctx, releaseID, hourFrom, hourTo)
	if err != nil {
		return PacingSnapshot{}, err
	}
	retries, err := db.ListHostRetries(ctx, releaseID)
	if err != nil {
		return PacingSnapshot{}, err
	}
	overrides, err := db.ListActiveOverridesForRelease(ctx, releaseID, now)
	if err != nil {
		return PacingSnapshot{}, err
	}

	hourTimes := make([]time.Time, 0, len(hourStarts))
	for _, s := range hourStarts {
		hourTimes = append(hourTimes, s.StartedAt)
	}
	return PacingSnapshot{
		ReleaseID:      releaseID,
		Now:            now,
		Policy:         pol,
		StartsToday:    startsToday,
		StartsThisHour: len(hourStarts),
		NextWindowAt:   pacing.NextWindow(now, pol, startsToday, hourTimes),
		Retries:        retries,
		Overrides:      overrides,
	}, nil
}

func scanHostOverride(row pgx.Row) (HostOverride, error) {
	var o HostOverride
	if err := row.Scan(&o.HostID, &o.ReleaseID, &o.Kind, &o.Reason, &o.CreatedBy, &o.CreatedAt, &o.ExpiresAt); err != nil {
		return HostOverride{}, err
	}
	o.CreatedAt = o.CreatedAt.UTC()
	o.ExpiresAt = utcPtr(o.ExpiresAt)
	return o, nil
}

// normalizePacingReleaseID canonicalizes a UUID release ID to its lowercase
// text form so a URL supplied in a different case still matches the text
// pacing tables. A non-UUID (future) release ID is trimmed and kept as-is.
func normalizePacingReleaseID(releaseID string) string {
	trimmed := strings.TrimSpace(releaseID)
	if id, err := uuid.Parse(trimmed); err == nil {
		return id.String()
	}
	return trimmed
}

func nullableUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
