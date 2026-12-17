package store

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/notification"
	"github.com/google/uuid"
)

func builtNotification(t *testing.T, kind notification.Kind, subjectKind notification.SubjectKind, subjectID string) notification.Notification {
	t.Helper()
	n, ok, err := notification.Build(kind, subjectKind, subjectID, notification.Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("build %s/%s: ok=%v err=%v", kind, subjectID, ok, err)
	}
	return n
}

func notificationBySubject(t *testing.T, db *DB, ctx context.Context, subjectID string) notification.Notification {
	t.Helper()
	n, err := scanNotification(db.Pool.QueryRow(ctx, `
		SELECT `+notificationSelect+` FROM rm.notification
		WHERE subject_id = $1
		ORDER BY (acked_at IS NULL) DESC, created_at DESC, id DESC LIMIT 1`, subjectID))
	if err != nil {
		t.Fatalf("read notification for %s: %v", subjectID, err)
	}
	return n
}

func notificationRows(t *testing.T, db *DB, ctx context.Context) int {
	t.Helper()
	var count int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.notification`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func auditRows(t *testing.T, db *DB, ctx context.Context) int {
	t.Helper()
	var count int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.audit_event`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestNotificationInsertDedupeOnUnacked(t *testing.T) {
	db, ctx := scratchDB(t, "notification_dedupe")
	n := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")

	inserted, err := db.InsertNotification(ctx, n)
	if err != nil || !inserted {
		t.Fatalf("first insert: inserted=%v err=%v", inserted, err)
	}
	inserted, err = db.InsertNotification(ctx, n)
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("an unacked duplicate must be a no-op")
	}
	if got := notificationRows(t, db, ctx); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
	count, err := db.UnackedNotificationCount(ctx)
	if err != nil || count != 1 {
		t.Fatalf("unacked count = %d err=%v, want 1", count, err)
	}
	list, err := db.ListNotifications(ctx, NotificationFilter{Unacked: true, Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("unacked list = %d err=%v, want 1", len(list), err)
	}
	if list[0].Kind != notification.KindHostFailed || list[0].SubjectID != "host-a" {
		t.Fatalf("listed notification = %+v", list[0])
	}

	// A different kind for the same subject has a different dedupe key and is a
	// separate notification.
	other := builtNotification(t, notification.KindHostStale, notification.SubjectHost, "host-a")
	inserted, err = db.InsertNotification(ctx, other)
	if err != nil || !inserted {
		t.Fatalf("different kind insert: inserted=%v err=%v", inserted, err)
	}
	if got := notificationRows(t, db, ctx); got != 2 {
		t.Fatalf("rows with two kinds = %d, want 2", got)
	}
}

// A2: an unacked row absorbs repeats; once acked, the same condition may create
// a new row. The first ack stays attributed to its operator.
func TestNotificationRecurrenceAfterAck(t *testing.T) {
	db, ctx := scratchDB(t, "notification_recurrence")
	n := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")

	if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
		t.Fatalf("first insert: inserted=%v err=%v", inserted, err)
	}
	first, acked, err := db.AckNotification(ctx, notificationBySubject(t, db, ctx, "host-a").ID, "alice")
	if err != nil || !acked {
		t.Fatalf("first ack: acked=%v err=%v", acked, err)
	}
	if first.AckedBy != "alice" || first.AckedAt == nil {
		t.Fatalf("first ack row = %+v", first)
	}

	// The condition recurs after the ack: the partial unique index no longer
	// covers the old row, so a new row is inserted.
	if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
		t.Fatalf("recurrence insert: inserted=%v err=%v", inserted, err)
	}
	if got := notificationRows(t, db, ctx); got != 2 {
		t.Fatalf("rows after recurrence = %d, want 2", got)
	}
	recurrence := notificationBySubject(t, db, ctx, "host-a")
	if recurrence.AckedAt != nil || recurrence.ID == first.ID {
		t.Fatalf("recurrence row = %+v, want a new unacked row", recurrence)
	}
	all, err := db.ListNotifications(ctx, NotificationFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != recurrence.ID || all[1].ID != first.ID {
		t.Fatalf("all list = %+v, want recurrence then acked row", all)
	}
	count, err := db.UnackedNotificationCount(ctx)
	if err != nil || count != 1 {
		t.Fatalf("unacked count = %d err=%v, want 1", count, err)
	}

	// Acking the recurrence and inserting again creates a third row.
	if _, acked, err := db.AckNotification(ctx, recurrence.ID, "bob"); err != nil || !acked {
		t.Fatalf("recurrence ack: acked=%v err=%v", acked, err)
	}
	if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
		t.Fatalf("third insert: inserted=%v err=%v", inserted, err)
	}
	if got := notificationRows(t, db, ctx); got != 3 {
		t.Fatalf("rows = %d, want 3", got)
	}
}

func TestNotificationAckFirstWins(t *testing.T) {
	db, ctx := scratchDB(t, "notification_ack")
	n := builtNotification(t, notification.KindHostStale, notification.SubjectHost, "host-a")
	if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
		t.Fatalf("insert: inserted=%v err=%v", inserted, err)
	}
	id := notificationBySubject(t, db, ctx, "host-a").ID

	ackedRow, acked, err := db.AckNotification(ctx, id, " alice ")
	if err != nil || !acked {
		t.Fatalf("first ack: acked=%v err=%v", acked, err)
	}
	if ackedRow.AckedBy != "alice" || ackedRow.AckedAt == nil {
		t.Fatalf("first ack row = %+v", ackedRow)
	}
	firstAt := *ackedRow.AckedAt

	second, acked, err := db.AckNotification(ctx, id, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if acked {
		t.Fatal("a second ack must not report a change")
	}
	if second.AckedBy != "alice" || second.AckedAt == nil || !second.AckedAt.Equal(firstAt) {
		t.Fatalf("second ack overwrote the first: %+v", second)
	}

	if _, _, err := db.AckNotification(ctx, uuid.New(), "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id err = %v, want ErrNotFound", err)
	}
	if _, _, err := db.AckNotification(ctx, id, "   "); !errors.Is(err, notification.ErrInvalid) {
		t.Fatalf("empty actor err = %v, want ErrInvalid", err)
	}
}

func TestNotificationAckAll(t *testing.T) {
	db, ctx := scratchDB(t, "notification_ack_all")
	subjects := []struct {
		kind    notification.Kind
		subject notification.SubjectKind
		id      string
	}{
		{notification.KindHostFailed, notification.SubjectHost, "host-a"},
		{notification.KindHostStale, notification.SubjectHost, "host-b"},
		{notification.KindAgentSilent, notification.SubjectAgent, "host-c"},
	}
	for _, s := range subjects {
		n := builtNotification(t, s.kind, s.subject, s.id)
		if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
			t.Fatalf("insert %s: inserted=%v err=%v", s.id, inserted, err)
		}
	}
	first := notificationBySubject(t, db, ctx, "host-a")
	if _, acked, err := db.AckNotification(ctx, first.ID, "alice"); err != nil || !acked {
		t.Fatalf("first ack: acked=%v err=%v", acked, err)
	}

	changed, err := db.AckAllNotifications(ctx, "bob")
	if err != nil || changed != 2 {
		t.Fatalf("ack all = %d err=%v, want 2", changed, err)
	}
	count, err := db.UnackedNotificationCount(ctx)
	if err != nil || count != 0 {
		t.Fatalf("unacked count = %d err=%v, want 0", count, err)
	}
	if got := notificationBySubject(t, db, ctx, "host-a"); got.AckedBy != "alice" {
		t.Fatalf("ack all overwrote first actor: %+v", got)
	}
	for _, subject := range []string{"host-b", "host-c"} {
		if got := notificationBySubject(t, db, ctx, subject); got.AckedBy != "bob" || got.AckedAt == nil {
			t.Fatalf("%s ack = %+v", subject, got)
		}
	}
	changed, err = db.AckAllNotifications(ctx, "bob")
	if err != nil || changed != 0 {
		t.Fatalf("second ack all = %d err=%v, want 0", changed, err)
	}
	if _, err := db.AckAllNotifications(ctx, ""); !errors.Is(err, notification.ErrInvalid) {
		t.Fatalf("empty actor err = %v, want ErrInvalid", err)
	}
}

func TestNotificationListLimitAndOrder(t *testing.T) {
	db, ctx := scratchDB(t, "notification_list")
	for i := 0; i < 5; i++ {
		n := builtNotification(t, notification.KindHostStale, notification.SubjectHost, "host-"+string(rune('a'+i)))
		if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
			t.Fatalf("insert %d: inserted=%v err=%v", i, inserted, err)
		}
	}
	base := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 5; i++ {
		subject := "host-" + string(rune('a'+i))
		if _, err := db.Pool.Exec(ctx, `
			UPDATE rm.notification SET created_at = $2 WHERE subject_id = $1`,
			subject, base.Add(-time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}

	list, err := db.ListNotifications(ctx, NotificationFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].SubjectID != "host-a" || list[1].SubjectID != "host-b" {
		t.Fatalf("limit 2 list = %+v, want host-a then host-b", list)
	}
	list, err = db.ListNotifications(ctx, NotificationFilter{Limit: 0})
	if err != nil || len(list) != 5 {
		t.Fatalf("default limit list = %d err=%v, want 5", len(list), err)
	}
	for i := 1; i < len(list); i++ {
		if list[i].CreatedAt.After(list[i-1].CreatedAt) {
			t.Fatalf("list is not newest-first: %v", list)
		}
	}

	first := notificationBySubject(t, db, ctx, "host-a")
	if _, acked, err := db.AckNotification(ctx, first.ID, "alice"); err != nil || !acked {
		t.Fatalf("ack: acked=%v err=%v", acked, err)
	}
	list, err = db.ListNotifications(ctx, NotificationFilter{Unacked: true, Limit: 10})
	if err != nil || len(list) != 4 {
		t.Fatalf("unacked list = %d err=%v, want 4", len(list), err)
	}
	if list[0].SubjectID != "host-b" {
		t.Fatalf("unacked list starts with %s, want host-b", list[0].SubjectID)
	}
}

func TestNotificationLimitNormalization(t *testing.T) {
	cases := map[int]int{
		-1:  defaultNotificationLimit,
		0:   defaultNotificationLimit,
		1:   1,
		50:  50,
		200: maxNotificationLimit,
		201: maxNotificationLimit,
		999: maxNotificationLimit,
	}
	for in, want := range cases {
		if got := notificationLimit(in); got != want {
			t.Fatalf("notificationLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestNotificationExpiry(t *testing.T) {
	db, ctx := scratchDB(t, "notification_expiry")
	old := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-old")
	if inserted, err := db.InsertNotification(ctx, old); err != nil || !inserted {
		t.Fatalf("old insert: inserted=%v err=%v", inserted, err)
	}
	past := time.Now().UTC().Add(-time.Hour)
	expired := builtNotification(t, notification.KindHostStale, notification.SubjectHost, "host-expired")
	expired.ExpiresAt = &past
	if inserted, err := db.InsertNotification(ctx, expired); err != nil || !inserted {
		t.Fatalf("expired insert: inserted=%v err=%v", inserted, err)
	}
	recent := builtNotification(t, notification.KindAgentSilent, notification.SubjectAgent, "agent-recent")
	if inserted, err := db.InsertNotification(ctx, recent); err != nil || !inserted {
		t.Fatalf("recent insert: inserted=%v err=%v", inserted, err)
	}
	ackedOld := builtNotification(t, notification.KindHostRegressed, notification.SubjectHost, "host-acked-old")
	if inserted, err := db.InsertNotification(ctx, ackedOld); err != nil || !inserted {
		t.Fatalf("acked old insert: inserted=%v err=%v", inserted, err)
	}
	ackedOldRow := notificationBySubject(t, db, ctx, "host-acked-old")
	if _, acked, err := db.AckNotification(ctx, ackedOldRow.ID, "alice"); err != nil || !acked {
		t.Fatalf("acked old ack: acked=%v err=%v", acked, err)
	}
	oldAt := time.Now().UTC().Add(-NotificationRetention - time.Hour)
	for _, subject := range []string{"host-old", "host-acked-old"} {
		if _, err := db.Pool.Exec(ctx, `UPDATE rm.notification SET created_at = $2 WHERE subject_id = $1`, subject, oldAt); err != nil {
			t.Fatal(err)
		}
	}

	// Explicit expiry is logical: the row is already hidden before the sweep.
	list, err := db.ListNotifications(ctx, NotificationFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("pre-sweep list = %d, want 3 (explicit expiry hidden)", len(list))
	}
	for _, n := range list {
		if n.SubjectID == "host-expired" {
			t.Fatal("explicitly expired notification is still listed")
		}
	}
	if _, err := db.GetNotification(ctx, notificationBySubject(t, db, ctx, "host-expired").ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired get err = %v, want ErrNotFound", err)
	}
	if _, _, err := db.AckNotification(ctx, notificationBySubject(t, db, ctx, "host-expired").ID, "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired ack err = %v, want ErrNotFound", err)
	}
	count, err := db.UnackedNotificationCount(ctx)
	if err != nil || count != 2 {
		t.Fatalf("pre-sweep unacked = %d err=%v, want 2", count, err)
	}

	changed, err := db.ExpireNotifications(ctx, time.Now().UTC())
	if err != nil || changed != 3 {
		t.Fatalf("expire = %d err=%v, want 3", changed, err)
	}
	if got := auditRows(t, db, ctx); got != 0 {
		t.Fatalf("expiry wrote %d audit events, want 0 (no audit per sweep)", got)
	}
	if got := notificationRows(t, db, ctx); got != 1 {
		t.Fatalf("rows after sweep = %d, want 1", got)
	}
	left := notificationBySubject(t, db, ctx, "agent-recent")
	if left.SubjectID != "agent-recent" {
		t.Fatalf("surviving row = %+v", left)
	}
	changed, err = db.ExpireNotifications(ctx, time.Now().UTC())
	if err != nil || changed != 0 {
		t.Fatalf("second expire = %d err=%v, want 0", changed, err)
	}
	if _, err := db.ExpireNotifications(ctx, time.Time{}); err == nil {
		t.Fatal("zero cutoff must fail closed")
	}
	if got := notificationRows(t, db, ctx); got != 1 {
		t.Fatalf("zero cutoff deleted rows: %d", got)
	}
}

// An expired unacked row must not suppress the recurrence of the same
// condition until the sweep runs.
func TestNotificationInsertReplacesExpiredDedupe(t *testing.T) {
	db, ctx := scratchDB(t, "notification_expired_dedupe")
	past := time.Now().UTC().Add(-time.Minute)
	n := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")
	n.ExpiresAt = &past
	if inserted, err := db.InsertNotification(ctx, n); err != nil || !inserted {
		t.Fatalf("expired insert: inserted=%v err=%v", inserted, err)
	}
	fresh := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")
	inserted, err := db.InsertNotification(ctx, fresh)
	if err != nil || !inserted {
		t.Fatalf("recurrence insert: inserted=%v err=%v, want inserted", inserted, err)
	}
	if got := notificationRows(t, db, ctx); got != 1 {
		t.Fatalf("rows = %d, want 1 (expired row replaced)", got)
	}
	got := notificationBySubject(t, db, ctx, "host-a")
	if got.ExpiresAt != nil {
		t.Fatalf("replacement still expires: %+v", got)
	}
	if count, err := db.UnackedNotificationCount(ctx); err != nil || count != 1 {
		t.Fatalf("unacked = %d err=%v, want 1", count, err)
	}
}

func TestNotificationInsertRejectsInvalid(t *testing.T) {
	db := &DB{}
	ctx := context.Background()
	base := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")
	cases := []struct {
		name   string
		mutate func(*notification.Notification)
	}{
		{"unknown kind", func(n *notification.Notification) { n.Kind = "host.unknown" }},
		{"wrong severity", func(n *notification.Notification) { n.Severity = notification.SeverityInfo }},
		{"wrong dedupe", func(n *notification.Notification) { n.DedupeKey = "host.stale:host-a" }},
		{"empty title", func(n *notification.Notification) { n.Title = "" }},
		{"oversized body", func(n *notification.Notification) { n.Body = string(make([]byte, notification.MaxBodyBytes+1)) }},
		{"ack state", func(n *notification.Notification) { now := time.Now(); n.AckedAt = &now; n.AckedBy = "alice" }},
	}
	for _, tc := range cases {
		n := base
		tc.mutate(&n)
		if _, err := db.InsertNotification(ctx, n); !errors.Is(err, notification.ErrInvalid) {
			t.Fatalf("%s: err = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestNotificationInsertConcurrentDedupe(t *testing.T) {
	db, ctx := scratchDB(t, "notification_concurrent")
	n := builtNotification(t, notification.KindHostJobStuck, notification.SubjectHost, "host-a")

	const workers = 8
	results := make([]bool, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = db.InsertNotification(ctx, n)
		}(i)
	}
	wg.Wait()
	inserted := 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if results[i] {
			inserted++
		}
	}
	if inserted != 1 {
		t.Fatalf("concurrent inserts = %d, want exactly 1", inserted)
	}
	if got := notificationRows(t, db, ctx); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
}

// A database without migration 021 degrades the notification surface only: the
// inbox reads empty, the badge is zero, and the insert reports the sentinel so
// the per-host path can consume the transition instead of retrying forever.
func TestNotificationMissingTableDegrades(t *testing.T) {
	db, ctx := scratchDB(t, "notification_missing")
	if _, err := db.Pool.Exec(ctx, `DROP TABLE rm.notification`); err != nil {
		t.Fatal(err)
	}
	list, err := db.ListNotifications(ctx, NotificationFilter{Unacked: true, Limit: 10})
	if err != nil || len(list) != 0 {
		t.Fatalf("list = %d err=%v, want an empty degradation", len(list), err)
	}
	count, err := db.UnackedNotificationCount(ctx)
	if err != nil || count != 0 {
		t.Fatalf("count = %d err=%v, want 0", count, err)
	}
	n := builtNotification(t, notification.KindHostFailed, notification.SubjectHost, "host-a")
	if _, err := db.InsertNotification(ctx, n); !errors.Is(err, ErrNotificationUnavailable) {
		t.Fatalf("insert err = %v, want ErrNotificationUnavailable", err)
	}
}
