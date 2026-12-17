package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/notification"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// cleanupNotificationHost removes every row a notification test can create for
// one host, so repeated runs on the shared database stay independent.
func cleanupNotificationHost(t *testing.T, srv *Server, hostID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM rm.notification WHERE subject_id=$1`,
			`DELETE FROM rm.host_attention WHERE host_id=$1`,
			`DELETE FROM rm.audit_event WHERE subject=$1`,
			`DELETE FROM rm.host_health WHERE host_id=$1`,
		} {
			_, _ = srv.DB.Pool.Exec(ctx, stmt, hostID)
		}
	})
	cleanupProjectionHost(t, srv, hostID)
}

func notificationsForSubject(t *testing.T, srv *Server, subjectID string) []notification.Notification {
	t.Helper()
	const selectColumns = `id, kind, severity, subject_kind, subject_id, title, body,
		dedupe_key, created_at, acked_at, COALESCE(acked_by,''), expires_at`
	rows, err := srv.DB.Pool.Query(context.Background(), `
		SELECT `+selectColumns+`
		FROM rm.notification WHERE subject_id=$1
		ORDER BY created_at, id`, subjectID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []notification.Notification{}
	for rows.Next() {
		var (
			n                       notification.Notification
			kind, severity, subject string
		)
		if err := rows.Scan(&n.ID, &kind, &severity, &subject, &n.SubjectID, &n.Title, &n.Body,
			&n.DedupeKey, &n.CreatedAt, &n.AckedAt, &n.AckedBy, &n.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		n.Kind = notification.Kind(kind)
		n.Severity = notification.Severity(severity)
		n.SubjectKind = notification.SubjectKind(subject)
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func notificationCount(t *testing.T, srv *Server) int {
	t.Helper()
	var count int
	if err := srv.DB.Pool.QueryRow(context.Background(), `SELECT count(*) FROM rm.notification`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func attentionRow(t *testing.T, srv *Server, hostID string) (string, []string, time.Time, bool) {
	t.Helper()
	var (
		state     string
		raw       []byte
		updatedAt time.Time
	)
	err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT state, attention, updated_at FROM rm.host_attention WHERE host_id=$1`, hostID).
		Scan(&state, &raw, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, time.Time{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var attention []string
	if err := json.Unmarshal(raw, &attention); err != nil {
		t.Fatal(err)
	}
	return state, attention, updatedAt.UTC(), true
}

func setHostLastSeen(t *testing.T, srv *Server, hostID string, at time.Time) {
	t.Helper()
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`UPDATE rm.host SET last_seen_at=$2 WHERE host_id=$1`, hostID, at.UTC()); err != nil {
		t.Fatal(err)
	}
	srv.invalidateFleetCache()
}

func setHostHealthDue(t *testing.T, srv *Server, hostID string, at time.Time) {
	t.Helper()
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`UPDATE rm.host_health SET last_due_at=$2 WHERE host_id=$1`, hostID, at.UTC()); err != nil {
		t.Fatal(err)
	}
}

// O7.1: notifications are generated only on a transition into attention. A
// steady /due or report writes nothing, one transition writes one row, and a
// condition that clears and recurs after the ack creates a new row.
func TestNotificationTransitionOnDueAndReport(t *testing.T) {
	srv := integrationServer(t)
	srv.StaleAfter = time.Hour
	srv.JobStuckAfter = time.Hour
	hostID := "notif-host-" + uuid.NewString()
	entryID := "notif-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 800000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	cleanupNotificationHost(t, srv, hostID)

	// First report: partial, no attention yet.
	putTestState(t, srv, hostID, uniqueVal)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("first report notifications = %d, want 0", len(got))
	}
	if state, attention, _, ok := attentionRow(t, srv, hostID); !ok || state != "partial" || len(attention) != 0 {
		t.Fatalf("first attention row = %q/%v (found %v), want partial/[]", state, attention, ok)
	}

	// /due queues the job: a state change, not an attention transition.
	due := getDueDoc(t, srv, hostID)
	jobID := installJobID(t, due)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("/due notifications = %d, want 0", len(got))
	}
	state, _, attentionAt, ok := attentionRow(t, srv, hostID)
	if !ok || state != "queued" {
		t.Fatalf("attention after /due = %q (found %v), want queued", state, ok)
	}

	// Steady /due: no new row, no attention write.
	time.Sleep(10 * time.Millisecond)
	getDueDoc(t, srv, hostID)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("steady /due notifications = %d, want 0", len(got))
	}
	if _, _, after, _ := attentionRow(t, srv, hostID); !after.Equal(attentionAt) {
		t.Fatalf("steady /due bumped attention updated_at: %v -> %v", attentionAt, after)
	}

	// The job fails: the next report transitions into the `failed` attention.
	tr := map[string]any{"toState": "failed", "transitionId": uuid.NewString(), "error": "apply failed"}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", tr); rr.Code != http.StatusOK {
		t.Fatalf("job transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
	putTestState(t, srv, hostID, uniqueVal)
	rows := notificationsForSubject(t, srv, hostID)
	if len(rows) != 1 {
		t.Fatalf("after failure notifications = %d, want 1 (%+v)", len(rows), rows)
	}
	failed := rows[0]
	if failed.Kind != notification.KindHostFailed || failed.Severity != notification.SeverityCritical ||
		failed.SubjectKind != notification.SubjectHost || failed.SubjectID != hostID {
		t.Fatalf("failure notification = %+v", failed)
	}
	if failed.AckedAt != nil || failed.Title == "" || failed.Body == "" {
		t.Fatalf("failure notification content = %+v", failed)
	}

	// Steady report and steady /due absorb repeats.
	putTestState(t, srv, hostID, uniqueVal)
	getDueDoc(t, srv, hostID)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 1 {
		t.Fatalf("steady report/due notifications = %d, want 1", len(got))
	}

	// Ack is durable and first-wins.
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/notifications/"+failed.ID.String()+"/ack", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("ack: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var ack notificationAckResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if !ack.Acked || ack.Notification.AckedBy != "lab:admin" || ack.Notification.AckedAt == nil {
		t.Fatalf("first ack = %+v", ack)
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/notifications/"+failed.ID.String()+"/ack", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Acked || ack.Notification.AckedBy != "lab:admin" {
		t.Fatalf("second ack changed the record: %+v", ack)
	}
	var auditCount int
	if err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM rm.audit_event
		WHERE action='notification.ack' AND subject=$1`, failed.ID.String()).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("notification.ack audit rows = %d, want 1 (first ack only)", auditCount)
	}

	// Stale: a report older than the threshold is a transition. The /due
	// snapshot is built before the last_due touch, so this is the stale flag.
	setHostLastSeen(t, srv, hostID, time.Now().UTC().Add(-2*time.Hour))
	getDueDoc(t, srv, hostID)
	rows = notificationsForSubject(t, srv, hostID)
	if len(rows) != 2 {
		t.Fatalf("stale notifications = %d, want 2 (%+v)", len(rows), rows)
	}
	stale := rows[len(rows)-1]
	if stale.Kind != notification.KindHostStale || stale.Severity != notification.SeverityWarning {
		t.Fatalf("stale notification = %+v", stale)
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/notifications/"+stale.ID.String()+"/ack", nil); rr.Code != http.StatusOK {
		t.Fatalf("stale ack: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// Clear the condition: no new row, the attention set drops the kind.
	setHostLastSeen(t, srv, hostID, time.Now().UTC())
	getDueDoc(t, srv, hostID)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 2 {
		t.Fatalf("cleared stale notifications = %d, want 2", len(got))
	}
	_, attention, _, _ := attentionRow(t, srv, hostID)
	for _, kind := range attention {
		if kind == string(notification.KindHostStale) {
			t.Fatalf("attention still contains host.stale after the clear: %v", attention)
		}
	}

	// Recurrence after the ack creates a new row (A2).
	setHostLastSeen(t, srv, hostID, time.Now().UTC().Add(-2*time.Hour))
	getDueDoc(t, srv, hostID)
	rows = notificationsForSubject(t, srv, hostID)
	if len(rows) != 3 {
		t.Fatalf("recurrence notifications = %d, want 3 (%+v)", len(rows), rows)
	}
	if rows[2].Kind != notification.KindHostStale || rows[2].AckedAt != nil || rows[2].ID == stale.ID {
		t.Fatalf("recurrence row = %+v, want a new unacked host.stale", rows[2])
	}
}

// O7.1: a satisfied -> non-satisfied projected state is host.regressed, even
// though it is not an attention reason.
func TestNotificationRegression(t *testing.T) {
	srv := integrationServer(t)
	hostID := "notif-regress-" + uuid.NewString()
	entryID := "notif-regress-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 800000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	cleanupNotificationHost(t, srv, hostID)

	// The host is already past the entry: satisfied, no attention.
	putTestState(t, srv, hostID, uniqueVal+1)
	if state, attention, _, ok := attentionRow(t, srv, hostID); !ok || state != "satisfied" || len(attention) != 0 {
		t.Fatalf("satisfied attention = %q/%v (found %v)", state, attention, ok)
	}
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("satisfied notifications = %d, want 0", len(got))
	}

	// A report that makes the entry applicable again is a regression.
	putTestState(t, srv, hostID, uniqueVal)
	rows := notificationsForSubject(t, srv, hostID)
	if len(rows) != 1 || rows[0].Kind != notification.KindHostRegressed ||
		rows[0].Severity != notification.SeverityWarning {
		t.Fatalf("regression notifications = %+v, want one host.regressed", rows)
	}
	// A steady non-satisfied report does not regress again.
	putTestState(t, srv, hostID, uniqueVal)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 1 {
		t.Fatalf("steady regression notifications = %d, want 1", len(got))
	}
}

// O7.1: liveness silent maps agent.silent (subject agent, host id); a host that
// never reported does not notify.
func TestNotificationAgentSilent(t *testing.T) {
	srv := integrationServer(t)
	srv.StaleAfter = time.Hour
	hostID := "notif-silent-" + uuid.NewString()
	putTestState(t, srv, hostID, 1)
	cleanupNotificationHost(t, srv, hostID)

	// The first /due creates the health row and touches last_due_at.
	getDueDoc(t, srv, hostID)
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("fresh host notifications = %d, want 0", len(got))
	}

	// Both the ObservedState report and the last /due are older than the
	// threshold: the next per-host evaluation sees a silent Agent. The cached
	// fleet pass is invalidated so it reads the backdated rows, and it is built
	// before this request's last_due touch.
	setHostLastSeen(t, srv, hostID, time.Now().UTC().Add(-2*time.Hour))
	setHostHealthDue(t, srv, hostID, time.Now().UTC().Add(-2*time.Hour))
	srv.invalidateFleetCache()
	getDueDoc(t, srv, hostID)

	var silent *notification.Notification
	for _, row := range notificationsForSubject(t, srv, hostID) {
		if row.Kind == notification.KindAgentSilent {
			copied := row
			silent = &copied
		}
	}
	if silent == nil {
		t.Fatalf("no agent.silent notification: %+v", notificationsForSubject(t, srv, hostID))
	}
	if silent.SubjectKind != notification.SubjectAgent || silent.SubjectID != hostID ||
		silent.Severity != notification.SeverityCritical {
		t.Fatalf("agent.silent = %+v", silent)
	}
}

// I4: the fleet pass and the read-only surfaces never write notifications or
// attention state.
func TestNotificationReadPathsDoNotWrite(t *testing.T) {
	srv := integrationServer(t)
	hostID := "notif-read-" + uuid.NewString()
	entryID := "notif-read-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 800000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})
	cleanupNotificationHost(t, srv, hostID)
	putTestState(t, srv, hostID, uniqueVal)
	getDueDoc(t, srv, hostID)

	beforeNotifications := notificationCount(t, srv)
	_, _, beforeAttention, ok := attentionRow(t, srv, hostID)
	if !ok {
		t.Fatal("attention row missing before the read-path check")
	}

	for _, path := range []string{
		"/api/rm/v1/fleet",
		"/api/rm/v1/parameters",
		"/api/rm/v1/hosts/" + hostID + "/parameters",
		"/api/rm/v1/hosts/" + hostID + "/due?release=" + releaseID,
	} {
		if rr := authedJSON(t, srv, http.MethodGet, path, nil); rr.Code != http.StatusOK {
			t.Fatalf("%s: code=%d body=%s", path, rr.Code, rr.Body.String())
		}
	}
	// /fleet/stream is an SSE read: cancel it after the handler started.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	req := httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet/stream", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	cancel()

	if after := notificationCount(t, srv); after != beforeNotifications {
		t.Fatalf("read paths wrote notifications: %d -> %d", beforeNotifications, after)
	}
	if _, _, afterAttention, _ := attentionRow(t, srv, hostID); !afterAttention.Equal(beforeAttention) {
		t.Fatalf("read paths wrote attention state: %v -> %v", beforeAttention, afterAttention)
	}
}

// O7.1: notification API shapes, RBAC, first-wins ack, audit, 404 and expiry.
func TestNotificationAPIAndRBAC(t *testing.T) {
	srv := integrationServer(t)
	prefix := "notif-api-" + uuid.NewString()
	hostID := prefix + "-host"
	otherID := prefix + "-other"
	t.Cleanup(func() {
		ctx := context.Background()
		for _, subject := range []string{hostID, otherID, prefix + "-expired"} {
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.notification WHERE subject_id=$1`, subject)
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.audit_event WHERE subject=$1`, subject)
		}
	})

	before := notificationCount(t, srv)
	n, ok, err := notification.Build(notification.KindHostStale, notification.SubjectHost, hostID,
		notification.Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("build: %v %v", ok, err)
	}
	other, ok, err := notification.Build(notification.KindHostJobStuck, notification.SubjectHost, otherID,
		notification.Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("build other: %v %v", ok, err)
	}
	if _, err := srv.DB.InsertNotifications(context.Background(), []notification.Notification{n, other}); err != nil {
		t.Fatal(err)
	}
	if after := notificationCount(t, srv); after != before+2 {
		t.Fatalf("inserted notifications = %d, want %d", after, before+2)
	}

	// Fleet reads the inbox and the badge.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/notifications?unacked=1&limit=50", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var listed []notification.Notification
	if err := json.Unmarshal(rr.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) < 2 {
		t.Fatalf("list = %d rows, want at least 2", len(listed))
	}
	var found notification.Notification
	for _, row := range listed {
		if row.SubjectID == hostID {
			found = row
		}
		if row.Kind == "" || row.Severity == "" || row.SubjectKind == "" || row.CreatedAt.IsZero() {
			t.Fatalf("listed row missing required fields: %+v", row)
		}
	}
	if found.ID == uuid.Nil {
		t.Fatalf("inserted notification missing from the list: %+v", listed)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/notifications/unacked-count", nil)
	var countBody struct {
		Count int64 `json:"count"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &countBody); err != nil {
		t.Fatal(err)
	}
	if countBody.Count < 2 {
		t.Fatalf("unacked count = %d, want at least 2", countBody.Count)
	}

	// RBAC: a fleet-narrowed lab identity reads but cannot ack; an ops-narrowed
	// identity cannot read but can ack. The Engine enforces roles, not just the
	// Portal.
	narrowed := func(role, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+srv.Key)
		req.Header.Set("X-Relando-Lab-Role", role)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rr := narrowed("fleet", http.MethodGet, "/api/rm/v1/notifications"); rr.Code != http.StatusOK {
		t.Fatalf("fleet read: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := narrowed("fleet", http.MethodPost, "/api/rm/v1/notifications/"+found.ID.String()+"/ack"); rr.Code != http.StatusForbidden {
		t.Fatalf("fleet ack: code=%d, want 403", rr.Code)
	}
	if rr := narrowed("ops", http.MethodGet, "/api/rm/v1/notifications"); rr.Code != http.StatusForbidden {
		t.Fatalf("ops read: code=%d, want 403", rr.Code)
	}

	// First ack wins and is audited once.
	rr = narrowed("ops", http.MethodPost, "/api/rm/v1/notifications/"+found.ID.String()+"/ack")
	if rr.Code != http.StatusOK {
		t.Fatalf("ops ack: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var ack notificationAckResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if !ack.Acked || ack.Notification.AckedBy != "lab:ops" {
		t.Fatalf("ops ack = %+v", ack)
	}
	rr = narrowed("ops", http.MethodPost, "/api/rm/v1/notifications/"+found.ID.String()+"/ack")
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Acked || ack.Notification.AckedBy != "lab:ops" {
		t.Fatalf("second ack = %+v", ack)
	}
	var audits int
	if err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM rm.audit_event
		WHERE action='notification.ack' AND subject=$1`, found.ID.String()).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("ack audit rows = %d, want 1", audits)
	}

	// Ack-all acks the remaining unacked rows and audits one batch event.
	rr = narrowed("ops", http.MethodPost, "/api/rm/v1/notifications/ack-all")
	if rr.Code != http.StatusOK {
		t.Fatalf("ack-all: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var ackAll notificationAckAllResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &ackAll); err != nil {
		t.Fatal(err)
	}
	if ackAll.Acked < 1 {
		t.Fatalf("ack-all = %d, want at least 1", ackAll.Acked)
	}
	if err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM rm.audit_event
		WHERE action='notification.ack-all' AND subject='notifications'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits < 1 {
		t.Fatal("ack-all wrote no audit event")
	}

	// Unknown and expired rows are 404 on ack (and hidden from reads).
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/notifications/"+uuid.NewString()+"/ack", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown ack: code=%d, want 404", rr.Code)
	}
	past := time.Now().UTC().Add(-time.Hour)
	expired, ok, err := notification.Build(notification.KindHostFailed, notification.SubjectHost, prefix+"-expired",
		notification.Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("build expired: %v %v", ok, err)
	}
	expired.ExpiresAt = &past
	if inserted, err := srv.DB.InsertNotification(context.Background(), expired); err != nil || !inserted {
		t.Fatalf("insert expired: inserted=%v err=%v", inserted, err)
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/notifications/"+expired.ID.String()+"/ack", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expired ack: code=%d, want 404", rr.Code)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/notifications?unacked=1&limit=200", nil)
	if strings.Contains(rr.Body.String(), prefix+"-expired") {
		t.Fatal("expired notification is still listed")
	}
}

// O7.1: the OpsJob rolled-back phase generates agent.rolled-back for the host.
func TestNotificationAgentRolledBack(t *testing.T) {
	srv := integrationServer(t)
	hostID := "notif-rollback-" + uuid.NewString()
	putTestState(t, srv, hostID, 1)
	cleanupNotificationHost(t, srv, hostID)

	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops", map[string]any{
		"hostId":      hostID,
		"requestedBy": "http-integration",
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ops: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		OpsID string `json:"opsId"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.OpsID == "" {
		t.Fatalf("create response: %v %s", err, rr.Body.String())
	}
	if got := notificationsForSubject(t, srv, hostID); len(got) != 0 {
		t.Fatalf("create ops notifications = %d, want 0", len(got))
	}

	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops/"+created.OpsID+"/transition", map[string]any{
		"toState": "failed", "phase": "rolled-back", "evidenceUri": "s3://evidence/rollback.json",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("ops transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rows := notificationsForSubject(t, srv, hostID)
	if len(rows) != 1 || rows[0].Kind != notification.KindAgentRolledBack ||
		rows[0].SubjectKind != notification.SubjectAgent || rows[0].SubjectID != hostID ||
		rows[0].Severity != notification.SeverityCritical {
		t.Fatalf("rolled-back notifications = %+v, want one agent.rolled-back", rows)
	}
	// A repeated rolled-back phase while unacked is absorbed by the dedupe key.
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops/"+created.OpsID+"/transition", map[string]any{
		"toState": "failed", "phase": "rolled-back",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("repeat ops transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := notificationsForSubject(t, srv, hostID); len(got) != 1 {
		t.Fatalf("repeat rolled-back notifications = %d, want 1", len(got))
	}
}
