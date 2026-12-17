package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/jackc/pgx/v5"
)

// GetReleaseSupplyLock returns the persisted release base lock (D8).
func (db *DB) GetReleaseSupplyLock(ctx context.Context, releaseID string) (supply.ReleaseSupplyLock, bool, error) {
	var lock supply.ReleaseSupplyLock
	var raw []byte
	err := db.Pool.QueryRow(ctx, `
		SELECT lock_json FROM rm.release_supply_lock WHERE release_id=$1::uuid`, releaseID).Scan(&raw)
	if err != nil {
		if err == pgx.ErrNoRows {
			return lock, false, nil
		}
		return lock, false, err
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lock, false, fmt.Errorf("release supply lock %s: %w", releaseID, err)
	}
	return lock, true, nil
}

// UpsertReleaseSupplyLock persists the release base lock. The lock is
// immutable for the slice; an explicit re-resolution is a later action.
func (db *DB) UpsertReleaseSupplyLock(ctx context.Context, lock supply.ReleaseSupplyLock) error {
	if lock.ReleaseID == "" || lock.Digest == "" {
		return fmt.Errorf("release supply lock: releaseId and digest required (fail-closed)")
	}
	raw, err := json.Marshal(lock)
	if err != nil {
		return err
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO rm.release_supply_lock (release_id, policy_version, lock_json, lock_digest)
		VALUES ($1::uuid,$2,$3,$4)
		ON CONFLICT (release_id) DO NOTHING`,
		lock.ReleaseID, lock.PolicyVersion, raw, lock.Digest)
	return err
}

// DeleteReleaseSupplyLock clears the stored release lock so the next /due
// re-resolves it explicitly (T7 re-resolution).
func (db *DB) DeleteReleaseSupplyLock(ctx context.Context, releaseID string) error {
	if strings.TrimSpace(releaseID) == "" {
		return fmt.Errorf("release supply lock: releaseId required (fail-closed)")
	}
	_, err := db.Pool.Exec(ctx, `DELETE FROM rm.release_supply_lock WHERE release_id=$1::uuid`, releaseID)
	return err
}

// UpsertHostSupplyLock records the effective lock digest served to a host.
// UpsertHostSupplyLock records the effective lock digest served to a host and
// reports whether a row changed. The conditional update keeps a steady /due
// path write-free: an unchanged digest performs no write and does not bump
// updated_at, while a changed digest is written atomically (the comparison and
// the write are one statement, so concurrent /due calls cannot interleave).
func (db *DB) UpsertHostSupplyLock(ctx context.Context, hostID, digest string) (bool, error) {
	if hostID == "" || digest == "" {
		return false, fmt.Errorf("host supply lock: hostId and digest required (fail-closed)")
	}
	ct, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_supply_lock (host_id, lock_digest, updated_at)
		VALUES ($1,$2,now())
		ON CONFLICT (host_id) DO UPDATE SET
			lock_digest = EXCLUDED.lock_digest,
			updated_at = now()
		WHERE rm.host_supply_lock.lock_digest IS DISTINCT FROM EXCLUDED.lock_digest`,
		hostID, digest)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}

// GetHostSupplyLock returns the last effective lock digest served to a host.
func (db *DB) GetHostSupplyLock(ctx context.Context, hostID string) (string, bool, error) {
	var digest string
	err := db.Pool.QueryRow(ctx, `SELECT lock_digest FROM rm.host_supply_lock WHERE host_id=$1`, hostID).Scan(&digest)
	if err != nil {
		if err == pgx.ErrNoRows {
			return "", false, nil
		}
		return "", false, err
	}
	return digest, true, nil
}
