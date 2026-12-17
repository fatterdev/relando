package store

// O4 rollout pacing read models used by the admission and transition paths.
//
// This file is additive to rollout_pacing.go: the reviewed core owns the tables
// and the idempotent writers, while these reads are shaped for the two hot
// callers. LoadHostPacingInputs is one round trip for the per-host /due path
// (fresh reads, read-your-writes); PacingPolicy is the small policy read used
// by the failure transition. The fleet snapshot build keeps using
// PacingSnapshot, which returns the whole release once per rebuild.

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

// HostPacingInputs is the complete admission input for one (host, release):
// the release policy, the UTC-day and trailing-hour start counts, and the
// host's latest retry projection and active override (both optional).
type HostPacingInputs struct {
	ReleaseID      string
	Now            time.Time
	Policy         policy.ReleasePolicy
	StartsToday    int
	StartsThisHour int
	// Started reports whether this host already has a first-start row for the
	// release. A started host with no retry state is mid-release and is not
	// paced.
	Started  bool
	Retry    *HostRetry
	Override *HostOverride
}

// PacingInput projects the read model into the pure pacer input. The caller
// sets Satisfied when it knows the host has no work; Decide short-circuits it
// before every gate.
func (h HostPacingInputs) PacingInput() *pacing.Input {
	in := &pacing.Input{
		Policy:         h.Policy,
		Now:            h.Now,
		StartsToday:    h.StartsToday,
		StartsThisHour: h.StartsThisHour,
		Started:        h.Started,
	}
	if h.Retry != nil {
		in.Attempts = h.Retry.Attempts
		in.LastFailedAt = h.Retry.LastFailedAt
		in.NextEligibleAt = h.Retry.NextEligibleAt
	}
	if h.Override != nil {
		o := h.Override.PacingOverride()
		in.Override = &o
	}
	return in
}

// LoadHostPacingInputs reads the admission inputs for one host and release in
// one round trip. It performs no writes. The release must exist; a missing
// release is ErrNotFound (the caller fails closed rather than admitting
// optimistically). An unreadable stored policy is an error.
func (db *DB) LoadHostPacingInputs(ctx context.Context, hostID, releaseID string, now time.Time) (HostPacingInputs, error) {
	hostID = strings.TrimSpace(hostID)
	releaseID = normalizePacingReleaseID(releaseID)
	if hostID == "" || releaseID == "" {
		return HostPacingInputs{}, fmt.Errorf("load host pacing inputs: hostId and releaseId required (fail-closed)")
	}
	if now.IsZero() {
		return HostPacingInputs{}, fmt.Errorf("load host pacing inputs: now required (fail-closed)")
	}
	now = now.UTC()
	dayFrom, _ := pacing.DayBounds(now)
	hourFrom, _ := pacing.HourBounds(now)

	var raw json.RawMessage
	var startsToday, startsThisHour int
	var started bool
	var attempts *int
	var lastFailedAt, nextEligibleAt *time.Time
	var lastJobID *uuid.UUID
	var oKind, oReason, oCreatedBy *string
	var oCreatedAt, oExpiresAt *time.Time
	err := db.Pool.QueryRow(ctx, `
		SELECT rel.policy_doc,
		       (SELECT count(*) FROM rm.rollout_start s
		         WHERE s.release_id=$1 AND s.started_at >= $4 AND s.started_at <= $5),
		       (SELECT count(*) FROM rm.rollout_start s
		         WHERE s.release_id=$1 AND s.started_at > $6 AND s.started_at <= $5),
		       EXISTS (SELECT 1 FROM rm.rollout_start s
		         WHERE s.release_id=$1 AND s.host_id=$2),
		       r.attempts, r.last_failed_at, r.next_eligible_at, r.last_job_id,
		       o.kind, o.reason, o.created_by, o.created_at, o.expires_at
		FROM rm.release rel
		LEFT JOIN rm.host_retry r
		  ON r.host_id=$2 AND r.release_id=$1
		LEFT JOIN LATERAL (
			SELECT kind, reason, created_by, created_at, expires_at
			FROM rm.host_override
			WHERE host_id=$2 AND release_id=$1
			  AND (expires_at IS NULL OR expires_at > $5)
			ORDER BY created_at DESC, kind
			LIMIT 1
		) o ON true
		WHERE rel.release_id=$3::uuid`,
		releaseID, hostID, releaseID, dayFrom, now, hourFrom).
		Scan(&raw, &startsToday, &startsThisHour, &started,
			&attempts, &lastFailedAt, &nextEligibleAt, &lastJobID,
			&oKind, &oReason, &oCreatedBy, &oCreatedAt, &oExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostPacingInputs{}, fmt.Errorf("%w: release %s", ErrNotFound, releaseID)
	}
	if err != nil {
		return HostPacingInputs{}, fmt.Errorf("load host pacing inputs %s/%s: %w", hostID, releaseID, err)
	}
	pol, err := policy.ParseReleasePolicy(raw)
	if err != nil {
		return HostPacingInputs{}, fmt.Errorf("load host pacing inputs %s/%s policy: %w", hostID, releaseID, err)
	}
	out := HostPacingInputs{
		ReleaseID: releaseID, Now: now, Policy: pol,
		StartsToday: startsToday, StartsThisHour: startsThisHour,
		Started: started,
	}
	if attempts != nil {
		out.Retry = &HostRetry{
			HostID: hostID, ReleaseID: releaseID, Attempts: *attempts,
			LastFailedAt: utcPtr(lastFailedAt), NextEligibleAt: utcPtr(nextEligibleAt),
			LastJobID: lastJobID,
		}
	}
	if oKind != nil {
		out.Override = &HostOverride{
			HostID: hostID, ReleaseID: releaseID, Kind: *oKind,
			Reason: valueOrEmpty(oReason), CreatedBy: valueOrEmpty(oCreatedBy),
			CreatedAt: utcValue(oCreatedAt), ExpiresAt: utcPtr(oExpiresAt),
		}
	}
	return out, nil
}

// PacingPolicy reads and validates the stored policy of a release. It does not
// require the release to be open: a failure transition for a job materialized
// before the release closed still records its retry state (admission ignores a
// closed release). A missing release is ErrNotFound.
func (db *DB) PacingPolicy(ctx context.Context, releaseID string) (policy.ReleasePolicy, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return policy.ReleasePolicy{}, fmt.Errorf("pacing policy: releaseId required (fail-closed)")
	}
	var raw json.RawMessage
	err := db.Pool.QueryRow(ctx, `
		SELECT policy_doc FROM rm.release WHERE release_id=$1::uuid`, releaseID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy.ReleasePolicy{}, fmt.Errorf("%w: release %s", ErrNotFound, releaseID)
	}
	if err != nil {
		return policy.ReleasePolicy{}, fmt.Errorf("pacing policy release %s: %w", releaseID, err)
	}
	pol, err := policy.ParseReleasePolicy(raw)
	if err != nil {
		return policy.ReleasePolicy{}, fmt.Errorf("pacing policy release %s: %w", releaseID, err)
	}
	return pol, nil
}

// ReleasePacingGauge reads the release pacing counters for the operator gauge.
// An unknown or closed release is ErrNotFound (the HTTP layer answers 400, the
// gauge never reports a closed campaign).
func (db *DB) ReleasePacingGauge(ctx context.Context, releaseID string, now time.Time) (PacingSnapshot, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return PacingSnapshot{}, fmt.Errorf("pacing gauge: releaseId required (fail-closed)")
	}
	if now.IsZero() {
		return PacingSnapshot{}, fmt.Errorf("pacing gauge: now required (fail-closed)")
	}
	var open uuid.UUID
	err := db.Pool.QueryRow(ctx, `
		SELECT release_id FROM rm.release
		WHERE release_id=$1::uuid AND closed_at IS NULL`, releaseID).Scan(&open)
	if errors.Is(err, pgx.ErrNoRows) {
		return PacingSnapshot{}, fmt.Errorf("%w: open release %s", ErrNotFound, releaseID)
	}
	if err != nil {
		return PacingSnapshot{}, fmt.Errorf("pacing gauge release %s: %w", releaseID, err)
	}
	return db.PacingSnapshot(ctx, releaseID, now)
}

// ListRolloutStartHosts returns the hosts that already recorded a first start
// for the release. The fleet pass uses it to leave a started host alone: a host
// that is mid-release (started, no failure state) must not be blocked by the
// day/hour budget its own start contributed to.
func (db *DB) ListRolloutStartHosts(ctx context.Context, releaseID string) (map[string]struct{}, error) {
	releaseID = normalizePacingReleaseID(releaseID)
	if releaseID == "" {
		return nil, fmt.Errorf("list rollout start hosts: releaseId required (fail-closed)")
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id FROM rm.rollout_start WHERE release_id=$1`, releaseID)
	if err != nil {
		return nil, fmt.Errorf("list rollout start hosts for release %s: %w", releaseID, err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var hostID string
		if err := rows.Scan(&hostID); err != nil {
			return nil, fmt.Errorf("scan rollout start host for release %s: %w", releaseID, err)
		}
		out[hostID] = struct{}{}
	}
	return out, rows.Err()
}

// GetInstallJobPacingRef returns the state, plan digest and release
// association of an install job. releaseID is empty for a legacy job that
// predates migration 022; the transition path then skips the pacing write
// instead of guessing a release. A missing job is found=false.
func (db *DB) GetInstallJobPacingRef(ctx context.Context, hostID string, jobID uuid.UUID) (state, planDigest, releaseID string, found bool, err error) {
	err = db.Pool.QueryRow(ctx, `
		SELECT state, COALESCE(plan_digest,''), COALESCE(release_id,'')
		FROM rm.install_job
		WHERE job_id=$1 AND host_id=$2`, jobID, hostID).Scan(&state, &planDigest, &releaseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return state, planDigest, releaseID, true, nil
}

func valueOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func utcValue(p *time.Time) time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.UTC()
}
