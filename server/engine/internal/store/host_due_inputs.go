package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrHostNotFound is returned when a per-host read targets an unknown host.
// Callers map it to 404 while a real store failure stays a 500.
var ErrHostNotFound = errors.New("host not found")

// HostDueInputs is the single per-host read /due and GET /parameters need: the
// host state document, the host's latest observations, the applied entry set,
// the persisted host supply-lock digest, the strict P14 confirmed digests and
// the last persisted collection projection (transition detection only).
// One round trip replaces five separate queries on the steady request path.
type HostDueInputs struct {
	State                 json.RawMessage
	Observations          []supply.Observation
	Applied               map[string]struct{}
	HostLockDigest        string
	HasHostLock           bool
	ConfirmedPlanDigest   string
	ConfirmedSupplyDigest string
	// CollectionDigest/State/ReleaseID/Requirements mirror the persisted
	// rm.host_collection_state row. HasCollectionState is false when the host
	// has no row (it has always been ready, or /due never ran) or when the
	// optional table is missing (CollectionStateDegraded).
	CollectionDigest       string
	CollectionState        string
	CollectionReleaseID    string
	CollectionRequirements json.RawMessage
	HasCollectionState     bool
	// CollectionStateDegraded reports that rm.host_collection_state is missing
	// (SQLSTATE 42P01) and transition detection is disabled for this read. The
	// core read still succeeds; the caller counts the degradation.
	CollectionStateDegraded bool
}

// CollectionSnapshot projects the persisted collection row into the transition
// input the /due writer consumes.
func (in HostDueInputs) CollectionSnapshot() CollectionSnapshot {
	return CollectionSnapshot{
		Digest:       in.CollectionDigest,
		State:        in.CollectionState,
		ReleaseID:    in.CollectionReleaseID,
		Requirements: in.CollectionRequirements,
		HasRow:       in.HasCollectionState,
	}
}

// isUndefinedTable reports SQLSTATE 42P01 (undefined_table), the error a
// rollback or a missing migration produces when the optional collection state
// table is absent. It unwraps pgx/pgconn errors so a wrapped failure is still
// classified.
func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42P01"
}

// collectionStateMissingLog logs the degraded mode once per process, not once
// per /due request (the metric counts every degraded read).
var collectionStateMissingLog sync.Once

const (
	hostDueInputsSelect = `
		SELECT
			h.state_doc,
			COALESCE((
				SELECT jsonb_agg(jsonb_build_object(
					'hostId', o.host_id,
					'endpointId', o.endpoint_id,
					'parameterId', o.parameter_id,
					'schemaVersion', o.schema_version,
					'value', o.value_json,
					'observedAt', o.observed_at,
					'status', o.status,
					'providerRef', o.provider_ref,
					'providerVersion', COALESCE(o.provider_version, ''),
					'providerContentHash', COALESCE(o.provider_content_hash, ''),
					'signingKeyId', COALESCE(o.signing_key_id, ''),
					'evidenceRef', COALESCE(o.evidence_ref, ''),
					'errorCode', COALESCE(o.error_code, ''),
					'errorDetail', COALESCE(o.error_detail, '')
				) ORDER BY o.parameter_id, o.endpoint_id)
				FROM rm.parameter_observation o
				WHERE o.host_id = h.host_id
			), '[]'::jsonb),
			COALESCE((
				SELECT jsonb_agg(entry_id)
				FROM (
					SELECT entry_id FROM rm.host_journal
					WHERE host_id = h.host_id AND status = 'applied'
					UNION
					SELECT entry_id FROM rm.install_job
					WHERE host_id = h.host_id AND state = 'succeeded' AND entry_id <> ''
				) applied_entries
			), '[]'::jsonb),
			(SELECT lock_digest FROM rm.host_supply_lock WHERE host_id = h.host_id),
			(SELECT plan_digest FROM rm.host_plan_confirm WHERE host_id = h.host_id),
			(SELECT supply_lock_digest FROM rm.host_plan_confirm WHERE host_id = h.host_id)`
	hostDueInputsCollectionColumns = `,
			cs.digest, cs.state, cs.release_id, cs.requirements`
	hostDueInputsFrom = `
		FROM rm.host h`
	hostDueInputsCollectionJoin = `
		LEFT JOIN rm.host_collection_state cs ON cs.host_id = h.host_id`
	hostDueInputsWhere = `
		WHERE h.host_id = $1`
)

func hostDueInputsQuery(withCollection bool) string {
	var b strings.Builder
	b.WriteString(hostDueInputsSelect)
	if withCollection {
		b.WriteString(hostDueInputsCollectionColumns)
	}
	b.WriteString(hostDueInputsFrom)
	if withCollection {
		b.WriteString(hostDueInputsCollectionJoin)
	}
	b.WriteString(hostDueInputsWhere)
	return b.String()
}

// LoadHostDueInputs reads every per-host input of the /due plan in one
// statement. The observations and applied entries are aggregated inside
// Postgres so the Engine pays one round trip instead of one per input; the
// scalar subqueries return NULL when the host has no lock or no confirmation.
//
// rm.host_collection_state is an optional audit-support table: when it is
// missing (SQLSTATE 42P01, for example after a rollback) the read retries
// without the collection columns, marks the result degraded, logs once and
// returns success. The optional table must never take /due, /parameters or
// observation reporting down.
func (db *DB) LoadHostDueInputs(ctx context.Context, hostID string) (HostDueInputs, error) {
	out, err := scanHostDueInputs(db.Pool.QueryRow(ctx, hostDueInputsQuery(true), hostID), true)
	if err == nil {
		return out, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return HostDueInputs{}, ErrHostNotFound
	}
	if !isUndefinedTable(err) {
		return HostDueInputs{}, err
	}
	collectionStateMissingLog.Do(func() {
		log.Printf("rm.host_collection_state is missing (SQLSTATE 42P01); collection transition detection is disabled until migration 014 is applied")
	})
	out, baseErr := scanHostDueInputs(db.Pool.QueryRow(ctx, hostDueInputsQuery(false), hostID), false)
	if errors.Is(baseErr, pgx.ErrNoRows) {
		return HostDueInputs{}, ErrHostNotFound
	}
	if baseErr != nil {
		return HostDueInputs{}, baseErr
	}
	out.CollectionStateDegraded = true
	return out, nil
}

func scanHostDueInputs(row pgx.Row, withCollection bool) (HostDueInputs, error) {
	var (
		out             HostDueInputs
		observations    []byte
		applied         []byte
		hostLock        *string
		confirmedPlan   *string
		confirmedSupply *string
	)
	var collectionDigest, collectionState, collectionRelease *string
	var collectionRequirements []byte
	dest := []any{&out.State, &observations, &applied, &hostLock, &confirmedPlan, &confirmedSupply}
	if withCollection {
		dest = append(dest, &collectionDigest, &collectionState, &collectionRelease, &collectionRequirements)
	}
	if err := row.Scan(dest...); err != nil {
		return HostDueInputs{}, err
	}

	if err := json.Unmarshal(observations, &out.Observations); err != nil {
		return HostDueInputs{}, fmt.Errorf("host due inputs: observations: %w", err)
	}
	var appliedIDs []string
	if err := json.Unmarshal(applied, &appliedIDs); err != nil {
		return HostDueInputs{}, fmt.Errorf("host due inputs: applied entries: %w", err)
	}
	out.Applied = make(map[string]struct{}, len(appliedIDs))
	for _, entryID := range appliedIDs {
		if entryID != "" {
			out.Applied[entryID] = struct{}{}
		}
	}
	if hostLock != nil {
		out.HostLockDigest = *hostLock
		out.HasHostLock = true
	}
	if confirmedPlan != nil {
		out.ConfirmedPlanDigest = *confirmedPlan
	}
	if confirmedSupply != nil {
		out.ConfirmedSupplyDigest = *confirmedSupply
	}
	if collectionDigest != nil {
		out.CollectionDigest = *collectionDigest
		out.HasCollectionState = true
	}
	if collectionState != nil {
		out.CollectionState = *collectionState
	}
	if collectionRelease != nil {
		out.CollectionReleaseID = *collectionRelease
	}
	if len(collectionRequirements) > 0 {
		out.CollectionRequirements = append(json.RawMessage(nil), collectionRequirements...)
	}
	return out, nil
}
