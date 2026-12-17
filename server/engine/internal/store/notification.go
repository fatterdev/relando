package store

// Durable operator notifications (O7).
//
// A notification is written only when the per-host transition path observes a
// transition into attention; the fleet pass, /parameters and ?release= never
// write (I4). Dedupe is enforced by the partial unique index on unacked rows
// (A2): an unacked row absorbs repeats, while a condition that clears and
// recurs after an ack creates a new row.
//
// Expiry is logical as well as physical. A row whose optional expires_at has
// passed is treated as absent by every read/ack path, and InsertNotification
// removes an expired unacked row for the same dedupe key before inserting so it
// cannot suppress a recurrence until the next sweep. ExpireNotifications then
// physically deletes rows at the 90-day retention (A13).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/notification"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// NotificationRetention is the v1 retention for notifications (A13). It applies
// to acked and unacked rows alike; the ack is audited by the API layer.
const NotificationRetention = 90 * 24 * time.Hour

// ErrNotificationUnavailable reports that rm.notification is missing (SQLSTATE
// 42P01, for example after a rollback before migration 021). It is a
// degradation of the notification surface only: the per-host path continues and
// the execution contract is untouched.
var ErrNotificationUnavailable = errors.New("notification store unavailable")

var notificationTableMissingLog sync.Once

func noteNotificationTableMissing() {
	notificationTableMissingLog.Do(func() {
		log.Printf("rm.notification is missing (SQLSTATE 42P01); the operator inbox is disabled until migration 021 is applied")
	})
}

const (
	defaultNotificationLimit = 50
	maxNotificationLimit     = 200
)

const notificationSelect = `id, kind, severity, subject_kind, subject_id, title, body,
	dedupe_key, created_at, acked_at, COALESCE(acked_by,''), expires_at`

// NotificationFilter selects the notification list projection. The zero value
// lists all live notifications newest-first with the default limit.
type NotificationFilter struct {
	// Unacked limits the result to notifications no operator has acked.
	Unacked bool
	// Limit is clamped to [1..200]; zero uses the API default of 50.
	Limit int
}

func notificationLimit(limit int) int {
	if limit <= 0 {
		return defaultNotificationLimit
	}
	if limit > maxNotificationLimit {
		return maxNotificationLimit
	}
	return limit
}

func scanNotification(row pgx.Row) (notification.Notification, error) {
	var (
		n                       notification.Notification
		kind, severity, subject string
	)
	if err := row.Scan(&n.ID, &kind, &severity, &subject, &n.SubjectID, &n.Title, &n.Body,
		&n.DedupeKey, &n.CreatedAt, &n.AckedAt, &n.AckedBy, &n.ExpiresAt); err != nil {
		return notification.Notification{}, err
	}
	n.Kind = notification.Kind(kind)
	n.Severity = notification.Severity(severity)
	n.SubjectKind = notification.SubjectKind(subject)
	n.CreatedAt = n.CreatedAt.UTC()
	if n.AckedAt != nil {
		acked := n.AckedAt.UTC()
		n.AckedAt = &acked
	}
	if n.ExpiresAt != nil {
		expires := n.ExpiresAt.UTC()
		n.ExpiresAt = &expires
	}
	return n, nil
}

// InsertNotification writes one new notification and reports whether the row
// was inserted. A duplicate unacked dedupe key is a no-op, not an error (A2),
// so a retried /due or a race between two Engine instances cannot spam or fail.
//
// ID is assigned here when the caller left it zero; created_at is the database
// clock. An expired unacked row for the same dedupe key is removed first, so an
// unobserved notification that aged out cannot suppress the new condition.
func (db *DB) InsertNotification(ctx context.Context, n notification.Notification) (bool, error) {
	inserted, err := db.InsertNotifications(ctx, []notification.Notification{n})
	return inserted == 1, err
}

// InsertNotifications writes a transition's notifications in one transaction
// and returns how many rows were actually inserted. A duplicate unacked dedupe
// key is a no-op (A2); an expired unacked row for the same key is replaced so
// it cannot suppress the recurrence. The whole set shares one transaction: a
// partial failure rolls back every row of the transition and the per-host path
// retries it on the next observation.
//
// Every notification is validated before the transaction starts, so an invalid
// kind/subject/text can never reach the table.
func (db *DB) InsertNotifications(ctx context.Context, list []notification.Notification) (int, error) {
	if len(list) == 0 {
		return 0, nil
	}
	prepared := make([]struct {
		n       notification.Notification
		id      uuid.UUID
		expires any
	}, 0, len(list))
	for _, n := range list {
		if err := notification.Validate(n); err != nil {
			return 0, err
		}
		if n.AckedAt != nil || strings.TrimSpace(n.AckedBy) != "" {
			return 0, fmt.Errorf("%w: a new notification cannot carry ack state", notification.ErrInvalid)
		}
		id := n.ID
		if id == uuid.Nil {
			id = uuid.New()
		}
		var expires any
		if n.ExpiresAt != nil {
			expires = n.ExpiresAt.UTC()
		}
		prepared = append(prepared, struct {
			n       notification.Notification
			id      uuid.UUID
			expires any
		}{n: n, id: id, expires: expires})
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inserted := 0
	for _, item := range prepared {
		if _, err := tx.Exec(ctx, `
			DELETE FROM rm.notification
			WHERE dedupe_key = $1 AND acked_at IS NULL
			  AND expires_at IS NOT NULL AND expires_at <= now()`, item.n.DedupeKey); err != nil {
			if isUndefinedTable(err) {
				noteNotificationTableMissing()
				return 0, ErrNotificationUnavailable
			}
			return 0, err
		}
		var returned uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO rm.notification (
				id, kind, severity, subject_kind, subject_id, title, body, dedupe_key, expires_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (dedupe_key) WHERE acked_at IS NULL DO NOTHING
			RETURNING id`,
			item.id, string(item.n.Kind), string(item.n.Severity), string(item.n.SubjectKind), item.n.SubjectID,
			item.n.Title, item.n.Body, item.n.DedupeKey, item.expires).Scan(&returned)
		if errors.Is(err, pgx.ErrNoRows) {
			// Another unacked row owns the dedupe key: the row is already
			// represented in the inbox.
			continue
		}
		if err != nil {
			if isUndefinedTable(err) {
				noteNotificationTableMissing()
				return 0, ErrNotificationUnavailable
			}
			return 0, err
		}
		inserted++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return inserted, nil
}

// ListNotifications returns live notifications newest-first. Expired rows are
// hidden until ExpireNotifications deletes them. A database without migration
// 021 degrades to an empty inbox: the bell and the fleet surfaces keep working,
// and only the notification read is unavailable.
func (db *DB) ListNotifications(ctx context.Context, filter NotificationFilter) ([]notification.Notification, error) {
	q := `SELECT ` + notificationSelect + ` FROM rm.notification
	      WHERE (expires_at IS NULL OR expires_at > now())`
	if filter.Unacked {
		q += ` AND acked_at IS NULL`
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT $1`
	rows, err := db.Pool.Query(ctx, q, notificationLimit(filter.Limit))
	if err != nil {
		if isUndefinedTable(err) {
			noteNotificationTableMissing()
			return []notification.Notification{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := []notification.Notification{}
	for rows.Next() {
		n, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		if isUndefinedTable(err) {
			return []notification.Notification{}, nil
		}
		return nil, err
	}
	return out, nil
}

// GetNotification returns one live notification, or ErrNotFound when the row is
// missing or expired.
func (db *DB) GetNotification(ctx context.Context, id uuid.UUID) (notification.Notification, error) {
	n, err := scanNotification(db.Pool.QueryRow(ctx, `
		SELECT `+notificationSelect+` FROM rm.notification
		WHERE id = $1 AND (expires_at IS NULL OR expires_at > now())`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return notification.Notification{}, fmt.Errorf("%w: notification %s", ErrNotFound, id)
	}
	if err != nil {
		return notification.Notification{}, err
	}
	return n, nil
}

// AckNotification records the first ack and returns the row plus whether this
// call performed the ack. The UPDATE only matches an unacked row, so a second
// operator (or a retry) reads the row and does not overwrite the first actor
// (A3). Acking a missing or expired row is ErrNotFound.
func (db *DB) AckNotification(ctx context.Context, id uuid.UUID, actor string) (notification.Notification, bool, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return notification.Notification{}, false, fmt.Errorf("%w: ack actor required", notification.ErrInvalid)
	}
	n, err := scanNotification(db.Pool.QueryRow(ctx, `
		UPDATE rm.notification
		SET acked_at = now(), acked_by = $2
		WHERE id = $1 AND acked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		RETURNING `+notificationSelect, id, actor))
	if err == nil {
		return n, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return notification.Notification{}, false, err
	}
	n, err = db.GetNotification(ctx, id)
	if err != nil {
		return notification.Notification{}, false, err
	}
	return n, false, nil
}

// AckAllNotifications acks every live unacked notification and returns how many
// rows this call changed. The first ack still wins: an already acked row keeps
// its original acked_by/acked_at.
func (db *DB) AckAllNotifications(ctx context.Context, actor string) (int64, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return 0, fmt.Errorf("%w: ack actor required", notification.ErrInvalid)
	}
	ct, err := db.Pool.Exec(ctx, `
		UPDATE rm.notification
		SET acked_at = now(), acked_by = $1
		WHERE acked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())`, actor)
	if err != nil {
		return 0, err
	}
	return ct.RowsAffected(), nil
}

// UnackedNotificationCount returns the shell badge count for live unacked rows.
// A missing notification table degrades to zero.
func (db *DB) UnackedNotificationCount(ctx context.Context) (int64, error) {
	var count int64
	err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.notification
		WHERE acked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())`).Scan(&count)
	if err != nil {
		if isUndefinedTable(err) {
			noteNotificationTableMissing()
			return 0, nil
		}
		return 0, err
	}
	return count, nil
}

// ExpireNotifications physically deletes rows past the 90-day retention and
// rows whose explicit expires_at has passed. It is idempotent and writes no
// audit event per sweep: notifications are an operator inbox, while the ack and
// the underlying host transition are already audited. A zero cutoff fails
// closed instead of deleting the whole inbox.
func (db *DB) ExpireNotifications(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, fmt.Errorf("notification expiry: zero cutoff (fail-closed)")
	}
	seconds := int64(NotificationRetention / time.Second)
	ct, err := db.Pool.Exec(ctx, `
		DELETE FROM rm.notification
		WHERE (expires_at IS NOT NULL AND expires_at <= $1)
		   OR (expires_at IS NULL AND created_at < $1 - make_interval(secs => $2))`,
		now.UTC(), seconds)
	if err != nil {
		if isUndefinedTable(err) {
			noteNotificationTableMissing()
			return 0, ErrNotificationUnavailable
		}
		return 0, err
	}
	return ct.RowsAffected(), nil
}
