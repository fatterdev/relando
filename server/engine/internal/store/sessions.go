package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// PortalSession is the server-side state behind an HttpOnly Portal cookie.
type PortalSession struct {
	Subject   string
	Roles     []string
	CSRFHash  string
	AuthMode  string
	Issuer    string
	ExpiresAt time.Time
}

// CreatePortalSession stores a new session. The caller supplies the hashed
// session id and hashed CSRF token; plaintext values never reach the store.
func (db *DB) CreatePortalSession(ctx context.Context, sessionHash, subject string, roles []string, csrfHash, authMode, issuer string, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("session ttl must be positive")
	}
	if roles == nil {
		roles = []string{}
	}
	rolesDoc, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO rm.portal_session
			(session_hash, subject, roles_doc, csrf_hash, auth_mode, issuer, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))`,
		sessionHash, subject, rolesDoc, csrfHash, authMode, nullIfEmpty(issuer), int(ttl.Seconds()))
	return err
}

// GetPortalSession resolves an active session and applies sliding expiry.
func (db *DB) GetPortalSession(ctx context.Context, sessionHash string, ttl time.Duration) (PortalSession, error) {
	var s PortalSession
	var rolesDoc []byte
	err := db.Pool.QueryRow(ctx, `
		UPDATE rm.portal_session
		SET last_seen_at = now(),
		    expires_at = CASE
		      WHEN expires_at < now() + make_interval(secs => $2) THEN now() + make_interval(secs => $3)
		      ELSE expires_at
		    END
		WHERE session_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > now()
		RETURNING subject, roles_doc, csrf_hash, auth_mode, COALESCE(issuer, ''), expires_at`,
		sessionHash, int((ttl/2).Seconds()), int(ttl.Seconds())).Scan(
		&s.Subject, &rolesDoc, &s.CSRFHash, &s.AuthMode, &s.Issuer, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return PortalSession{}, ErrNotFound
	}
	if err != nil {
		return PortalSession{}, err
	}
	if err := json.Unmarshal(rolesDoc, &s.Roles); err != nil {
		return PortalSession{}, err
	}
	s.ExpiresAt = s.ExpiresAt.UTC()
	return s, nil
}

// RevokePortalSession revokes a session idempotently.
func (db *DB) RevokePortalSession(ctx context.Context, sessionHash string) error {
	_, err := db.Pool.Exec(ctx, `
		UPDATE rm.portal_session
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE session_hash = $1`, sessionHash)
	return err
}

// CleanupPortalSessions removes long-expired and long-revoked rows.
func (db *DB) CleanupPortalSessions(ctx context.Context) error {
	_, err := db.Pool.Exec(ctx, `
		DELETE FROM rm.portal_session
		WHERE expires_at < now() - interval '7 days'
		   OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days')`)
	return err
}
