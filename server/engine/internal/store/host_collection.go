package store

// Durable collection transition state (D11 follow-up).
//
// The collection projection is read-only and informational: planDigest and
// supplyLockDigest still gate execution (P14 unchanged). This table exists only
// so the per-host /due path can emit exactly one audit event per actual
// collection-digest change. It is written only by /due (never by the fleet
// pass or GET /parameters) and only when the digest changes.
//
// The table is optional at runtime: LoadHostDueInputs tolerates SQLSTATE 42P01
// and degrades to no transition detection, so a rollback or a missing
// migration cannot take /due down.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CollectionSnapshot is one persisted collection projection. HasRow reports
// whether rm.host_collection_state had a row when /due read the host; when it
// is false every other field is empty and the next write is the first one.
//
// Digest is the informational collection digest reported by /due at the last
// recorded transition. It excludes the requirement detail (display-only), so a
// relative-age tick is not a transition.
type CollectionSnapshot struct {
	Digest       string
	State        string
	ReleaseID    string
	Requirements json.RawMessage
	HasRow       bool
}

// RecordCollectionTransition writes the new collection projection and one audit
// event in a single transaction, guarded by a compare-and-swap on the digest:
//
//   - a duplicate /due with the same digest writes nothing (the WHERE clause
//     rejects it);
//   - two concurrent /due calls for one host serialize on the row lock; the
//     loser writes nothing when it computed the same digest and converges on
//     the next tick when it computed a different one (one event per persisted
//     transition);
//   - a stale retry computed against an older digest cannot overwrite a newer
//     one (the CAS on the previous digest fails; the next tick converges).
//
// wrote is false when the CAS rejected the write. The audit row is only
// inserted when the state row actually changed, so a retry can never duplicate
// an event.
func (db *DB) RecordCollectionTransition(ctx context.Context, hostID string, prev, next CollectionSnapshot, payload json.RawMessage) (bool, error) {
	if next.Digest == "" {
		return false, fmt.Errorf("collection transition: empty digest")
	}
	requirements := next.Requirements
	if len(requirements) == 0 {
		requirements = json.RawMessage("[]")
	}
	if len(payload) == 0 {
		return false, fmt.Errorf("collection transition: empty payload")
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var written string
	err = tx.QueryRow(ctx, `
		INSERT INTO rm.host_collection_state (host_id, digest, state, release_id, requirements, updated_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (host_id) DO UPDATE
		  SET digest = $2, state = $3, release_id = $4, requirements = $5, updated_at = now()
		  WHERE rm.host_collection_state.digest = $6
		    AND rm.host_collection_state.digest IS DISTINCT FROM $2
		RETURNING digest`,
		hostID, next.Digest, next.State, next.ReleaseID, requirements, prev.Digest).Scan(&written)
	if err == pgx.ErrNoRows {
		// CAS rejected: no state change, no event. Commit the read-only tx.
		return false, tx.Commit(ctx)
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.audit_event (event_id, actor, action, subject, payload)
		VALUES ($1,'system:engine','host.collection.transition',$2,$3)`,
		uuid.New(), hostID, payload); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
