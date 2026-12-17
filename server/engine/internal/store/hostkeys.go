package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// HostKeyInfo is the non-secret metadata for a per-host machine key.
type HostKeyInfo struct {
	KeyID       string     `json:"keyId"`
	HostID      string     `json:"hostId"`
	Label       string     `json:"label,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	CreatedBy   string     `json:"createdBy"`
	RetireAfter *time.Time `json:"retireAfter,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	LastUsedAt  *time.Time `json:"lastUsedAt,omitempty"`
	State       string     `json:"state"`
}

func hostKeyState(now time.Time, retireAfter, revokedAt *time.Time) string {
	switch {
	case revokedAt != nil:
		return "revoked"
	case retireAfter != nil && !retireAfter.After(now):
		return "expired"
	case retireAfter != nil:
		return "retiring"
	default:
		return "active"
	}
}

// CreateHostKey registers a new key and ensures the host row exists. The caller
// supplies the key id and secret hash; the plaintext token never reaches the store.
func (db *DB) CreateHostKey(ctx context.Context, hostID, keyID, secretHash, label, createdBy string) (HostKeyInfo, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return HostKeyInfo{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `INSERT INTO rm.host (host_id) VALUES ($1) ON CONFLICT (host_id) DO NOTHING`, hostID); err != nil {
		return HostKeyInfo{}, err
	}
	var created time.Time
	if err := tx.QueryRow(ctx, `
		INSERT INTO rm.host_key (key_id, host_id, secret_hash, label, created_by)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at`,
		keyID, hostID, secretHash, nullIfEmpty(label), createdBy).Scan(&created); err != nil {
		return HostKeyInfo{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return HostKeyInfo{}, err
	}
	return HostKeyInfo{
		KeyID:     keyID,
		HostID:    hostID,
		Label:     label,
		CreatedAt: created.UTC(),
		CreatedBy: createdBy,
		State:     "active",
	}, nil
}

// ListHostKeys returns key metadata (never secrets) newest first.
func (db *DB) ListHostKeys(ctx context.Context, hostID string) ([]HostKeyInfo, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT key_id, host_id, COALESCE(label, ''), created_at, created_by,
		       retire_after, revoked_at, last_used_at
		FROM rm.host_key
		WHERE host_id = $1
		ORDER BY created_at DESC, key_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	out := []HostKeyInfo{}
	for rows.Next() {
		var k HostKeyInfo
		if err := rows.Scan(&k.KeyID, &k.HostID, &k.Label, &k.CreatedAt, &k.CreatedBy,
			&k.RetireAfter, &k.RevokedAt, &k.LastUsedAt); err != nil {
			return nil, err
		}
		k.CreatedAt = k.CreatedAt.UTC()
		k.State = hostKeyState(now, k.RetireAfter, k.RevokedAt)
		out = append(out, k)
	}
	return out, rows.Err()
}

// RotateHostKey inserts a new key and retires the old one(s) after grace.
// When all is true every active key for the host is retired; otherwise only
// oldKeyID (which must belong to the host).
func (db *DB) RotateHostKey(ctx context.Context, hostID, oldKeyID, newKeyID, newSecretHash, label, createdBy string, grace time.Duration, all bool) ([]string, error) {
	if grace <= 0 {
		return nil, fmt.Errorf("grace must be positive")
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `INSERT INTO rm.host (host_id) VALUES ($1) ON CONFLICT (host_id) DO NOTHING`, hostID); err != nil {
		return nil, err
	}

	retireAt := time.Now().UTC().Add(grace)
	retired := []string{}
	if all {
		rows, err := tx.Query(ctx, `
			UPDATE rm.host_key
			SET retire_after = LEAST(COALESCE(retire_after, $2), $2)
			WHERE host_id = $1
			  AND revoked_at IS NULL
			  AND (retire_after IS NULL OR retire_after > now())
			RETURNING key_id`, hostID, retireAt)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			retired = append(retired, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	} else {
		if oldKeyID == "" {
			return nil, fmt.Errorf("old key id required")
		}
		var id string
		err := tx.QueryRow(ctx, `
			UPDATE rm.host_key
			SET retire_after = LEAST(COALESCE(retire_after, $3), $3)
			WHERE host_id = $1
			  AND key_id = $2
			  AND revoked_at IS NULL
			  AND (retire_after IS NULL OR retire_after > now())
			RETURNING key_id`, hostID, oldKeyID, retireAt).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		retired = append(retired, id)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.host_key (key_id, host_id, secret_hash, label, created_by)
		VALUES ($1, $2, $3, $4, $5)`,
		newKeyID, hostID, newSecretHash, nullIfEmpty(label), createdBy); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return retired, nil
}

// RevokeHostKey revokes a key immediately. Already-revoked keys are idempotent.
func (db *DB) RevokeHostKey(ctx context.Context, hostID, keyID string) error {
	tag, err := db.Pool.Exec(ctx, `
		UPDATE rm.host_key
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE host_id = $1 AND key_id = $2`, hostID, keyID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveHostKey returns the host and secret hash for an active key. It also
// records last use at most once per minute to bound write amplification.
func (db *DB) ResolveHostKey(ctx context.Context, keyID string) (hostID, secretHash string, err error) {
	err = db.Pool.QueryRow(ctx, `
		WITH touched AS (
			UPDATE rm.host_key
			SET last_used_at = now()
			WHERE key_id = $1
			  AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
		)
		SELECT host_id, secret_hash
		FROM rm.host_key
		WHERE key_id = $1
		  AND revoked_at IS NULL
		  AND (retire_after IS NULL OR retire_after > now())`, keyID).Scan(&hostID, &secretHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return hostID, secretHash, err
}

// GetOpsHostID returns the host that owns an OpsJob (used for machine binding).
func (db *DB) GetOpsHostID(ctx context.Context, opsID uuid.UUID) (string, error) {
	var hostID string
	err := db.Pool.QueryRow(ctx, `SELECT host_id FROM rm.ops_job WHERE ops_id = $1`, opsID).Scan(&hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return hostID, err
}
