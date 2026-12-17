package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type hostProjectionRow struct {
	ReleaseID string
	State     string
	Reason    string
	Since     time.Time
	UpdatedAt time.Time
}

func loadHostProjection(t *testing.T, srv *Server, hostID string) (hostProjectionRow, bool) {
	t.Helper()
	var row hostProjectionRow
	err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT COALESCE(release_id,''), state, COALESCE(reason,''), since, updated_at
		FROM rm.host_state_current WHERE host_id=$1`, hostID).
		Scan(&row.ReleaseID, &row.State, &row.Reason, &row.Since, &row.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return hostProjectionRow{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	row.Since = row.Since.UTC()
	row.UpdatedAt = row.UpdatedAt.UTC()
	return row, true
}

type hostTransitionRow struct {
	FromState  string
	ToState    string
	ReleaseID  string
	Reason     string
	PlanDigest string
	Source     string
	At         time.Time
}

func loadHostTransitions(t *testing.T, srv *Server, hostID string) []hostTransitionRow {
	t.Helper()
	rows, err := srv.DB.Pool.Query(context.Background(), `
		SELECT from_state, to_state, COALESCE(release_id,''), COALESCE(reason,''),
		       COALESCE(plan_digest,''), source, at
		FROM rm.host_state_transition
		WHERE host_id=$1 ORDER BY at DESC, id DESC`, hostID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []hostTransitionRow{}
	for rows.Next() {
		var row hostTransitionRow
		if err := rows.Scan(&row.FromState, &row.ToState, &row.ReleaseID, &row.Reason,
			&row.PlanDigest, &row.Source, &row.At); err != nil {
			t.Fatal(err)
		}
		row.At = row.At.UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// cleanupProjectionHost removes a test host and every row a /due or report can
// create for it, so repeated runs on the lab database stay independent.
func cleanupProjectionHost(t *testing.T, srv *Server, hostID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM rm.install_job WHERE host_id=$1`,
			`DELETE FROM rm.host_journal WHERE host_id=$1`,
			`DELETE FROM rm.host_plan_confirm WHERE host_id=$1`,
			`DELETE FROM rm.host_supply_lock WHERE host_id=$1`,
			`DELETE FROM rm.host_collection_state WHERE host_id=$1`,
			`DELETE FROM rm.parameter_observation WHERE host_id=$1`,
			`DELETE FROM rm.audit_event WHERE subject=$1`,
			`DELETE FROM rm.host_state_transition WHERE host_id=$1`,
			`DELETE FROM rm.host_state_current WHERE host_id=$1`,
			`DELETE FROM rm.host WHERE host_id=$1`,
		} {
			_, _ = srv.DB.Pool.Exec(ctx, stmt, hostID)
		}
	})
}

func installJobID(t *testing.T, due map[string]any) string {
	t.Helper()
	jobs, _ := due["installJobs"].([]any)
	if len(jobs) == 0 {
		t.Fatalf("due has no installJobs: %v", due)
	}
	m, _ := jobs[0].(map[string]any)
	id, _ := m["jobId"].(string)
	if id == "" {
		t.Fatalf("install job without jobId: %v", m)
	}
	return id
}

// O3.2: the report path and /due are the only writers. A report projects the
// exact Fleet state; /due records the state change once; the steady path writes
// nothing; a report can regress and re-enter a host.
func TestHostProjectionDueAndReportTransitions(t *testing.T) {
	srv := integrationServer(t)
	hostID := "proj-host-" + uuid.NewString()
	entryID := "proj-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})
	cleanupProjectionHost(t, srv, hostID)

	// The report path has no plan in hand, but it must still project the same
	// Fleet vocabulary: one pending step is `partial`, not a second classifier.
	putTestState(t, srv, hostID, uniqueVal)
	current, ok := loadHostProjection(t, srv, hostID)
	if !ok || current.State != "partial" || current.ReleaseID != releaseID {
		t.Fatalf("report projection = %+v (found %v), want partial/%s", current, ok, releaseID)
	}
	if rows := loadHostTransitions(t, srv, hostID); len(rows) != 0 {
		t.Fatalf("first report transitions = %d, want 0", len(rows))
	}
	firstSince := current.Since

	// /due synchronizes the queued job and records one transition.
	due := getDueDoc(t, srv, hostID)
	planDigest, _ := due["planDigest"].(string)
	lockDigest, _ := due["supplyLockDigest"].(string)
	current, _ = loadHostProjection(t, srv, hostID)
	if current.State != "queued" {
		t.Fatalf("projection after /due = %q, want queued", current.State)
	}
	if !current.Since.After(firstSince) {
		t.Fatalf("state change kept since %v, want after %v", current.Since, firstSince)
	}
	rows := loadHostTransitions(t, srv, hostID)
	if len(rows) != 1 {
		t.Fatalf("transitions after /due = %d, want 1", len(rows))
	}
	if rows[0].FromState != "partial" || rows[0].ToState != "queued" ||
		rows[0].ReleaseID != releaseID || rows[0].Source != store.HostProjectionSourceDue {
		t.Fatalf("first transition = %+v", rows[0])
	}

	// Steady /due: same state, same release, same digest → no write at all, and
	// the additive projection leaves the P14 plan/lock digests untouched.
	time.Sleep(10 * time.Millisecond)
	steady := getDueDoc(t, srv, hostID)
	if steady["planDigest"] != planDigest || steady["supplyLockDigest"] != lockDigest {
		t.Fatalf("steady /due moved plan/lock digest: %v/%v, want %v/%v",
			steady["planDigest"], steady["supplyLockDigest"], planDigest, lockDigest)
	}
	current, _ = loadHostProjection(t, srv, hostID)
	if rows := loadHostTransitions(t, srv, hostID); len(rows) != 1 {
		t.Fatalf("steady /due transitions = %d, want 1", len(rows))
	}
	if !current.UpdatedAt.Before(time.Now().Add(-5 * time.Millisecond)) {
		t.Fatalf("steady /due bumped updated_at to %v", current.UpdatedAt)
	}

	// The host applies the step: terminal succeeded, then a report with the
	// advanced dimension is `satisfied` and records a report-sourced transition.
	jobID := installJobID(t, due)
	tr := map[string]any{"toState": "succeeded", "transitionId": uuid.NewString()}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", tr); rr.Code != http.StatusOK {
		t.Fatalf("transition job: code=%d body=%s", rr.Code, rr.Body.String())
	}
	putTestState(t, srv, hostID, uniqueVal+1)
	current, _ = loadHostProjection(t, srv, hostID)
	if current.State != "satisfied" {
		t.Fatalf("projection after success = %q, want satisfied", current.State)
	}
	rows = loadHostTransitions(t, srv, hostID)
	if len(rows) != 2 || rows[0].FromState != "queued" || rows[0].ToState != "satisfied" ||
		rows[0].Source != store.HostProjectionSourceReport {
		t.Fatalf("transitions after report success = %+v", rows)
	}

	// Repeating the same report is free.
	putTestState(t, srv, hostID, uniqueVal+1)
	if rows := loadHostTransitions(t, srv, hostID); len(rows) != 2 {
		t.Fatalf("steady report transitions = %d, want 2", len(rows))
	}

	// Regression: an empty report is `missing`; re-reporting the satisfied
	// dimension is a re-entry. Both are ordinary transitions.
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", map[string]any{}); rr.Code != http.StatusNoContent {
		t.Fatalf("empty state report: code=%d body=%s", rr.Code, rr.Body.String())
	}
	current, _ = loadHostProjection(t, srv, hostID)
	if current.State != "missing" || current.ReleaseID != "" {
		t.Fatalf("projection after empty report = %+v, want missing/\"\"", current)
	}
	rows = loadHostTransitions(t, srv, hostID)
	if len(rows) != 3 || rows[0].FromState != "satisfied" || rows[0].ToState != "missing" ||
		rows[0].Source != store.HostProjectionSourceReport {
		t.Fatalf("regression transition = %+v", rows)
	}
	putTestState(t, srv, hostID, uniqueVal+1)
	rows = loadHostTransitions(t, srv, hostID)
	if len(rows) != 4 || rows[0].FromState != "missing" || rows[0].ToState != "satisfied" {
		t.Fatalf("re-entry transition = %+v", rows)
	}

}

// O3.2/I4: the fleet pass, both parameters read models and the read-only
// `?release=` drill-down never write the projection or its ledger.
func TestHostProjectionReadPathsWriteNothing(t *testing.T) {
	srv := integrationServer(t)
	hostID := "proj-read-host-" + uuid.NewString()
	entryID := "proj-read-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})
	cleanupProjectionHost(t, srv, hostID)

	putTestState(t, srv, hostID, uniqueVal)
	getDueDoc(t, srv, hostID)
	current, ok := loadHostProjection(t, srv, hostID)
	if !ok {
		t.Fatal("expected a projection after /due")
	}
	transitions := len(loadHostTransitions(t, srv, hostID))

	getParametersDoc(t, srv, hostID)
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	srv.invalidateFleetCache()
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil); rr.Code != http.StatusOK {
		t.Fatalf("GET /fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?releaseId="+releaseID, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET /fleet?releaseId: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due?release="+releaseID, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET /due?release: code=%d body=%s", rr.Code, rr.Body.String())
	}

	after, _ := loadHostProjection(t, srv, hostID)
	if !after.UpdatedAt.Equal(current.UpdatedAt) || after.State != current.State {
		t.Fatalf("a read path wrote the projection: %+v -> %+v", current, after)
	}
	if got := len(loadHostTransitions(t, srv, hostID)); got != transitions {
		t.Fatalf("a read path appended a transition: %d -> %d", transitions, got)
	}
}

// O3.2: stateSince uses the durable projection, then the oldest active job,
// then lastSeenAt; a host with no source omits both fields. A release-filtered
// view uses the projection only when it describes the filtered release.
func TestFleetStateSinceFallback(t *testing.T) {
	srv := integrationServer(t)
	projectedHost := "age-projected-" + uuid.NewString()
	jobHost := "age-job-" + uuid.NewString()
	seenHost := "age-seen-" + uuid.NewString()
	emptyHost := "age-empty-" + uuid.NewString()
	entryID := "age-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})
	for _, hostID := range []string{projectedHost, jobHost, seenHost, emptyHost} {
		cleanupProjectionHost(t, srv, hostID)
	}

	putTestState(t, srv, projectedHost, uniqueVal)
	projection, ok := loadHostProjection(t, srv, projectedHost)
	if !ok {
		t.Fatal("expected a projection for the report host")
	}

	ctx := context.Background()
	jobAt := time.Now().UTC().Add(-90 * time.Minute)
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.host (host_id, last_seen_at, state_doc)
		VALUES ($1, $2, '{}'::jsonb)`, jobHost, time.Now().UTC().Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.install_job (job_id, host_id, entry_id, rev, state, updated_at)
		VALUES ($1, $2, 'age-job-entry', 1, 'queued', $3)`, uuid.New(), jobHost, jobAt); err != nil {
		t.Fatal(err)
	}
	seenAt := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.host (host_id, last_seen_at, state_doc)
		VALUES ($1, $2, '{}'::jsonb)`, seenHost, seenAt); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.host (host_id, last_seen_at, state_doc)
		VALUES ($1, NULL, '{}'::jsonb)`, emptyHost); err != nil {
		t.Fatal(err)
	}

	srv.invalidateFleetCache()
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID          string `json:"hostId"`
			State           string `json:"state"`
			StateSince      string `json:"stateSince"`
			StateAgeSeconds *int64 `json:"stateAgeSeconds"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	rows := map[string]struct {
		State string
		Since string
		Age   *int64
	}{}
	for _, h := range snap.Hosts {
		rows[h.HostID] = struct {
			State string
			Since string
			Age   *int64
		}{h.State, h.StateSince, h.StateAgeSeconds}
	}
	projected := rows[projectedHost]
	if projected.Since != projection.Since.Format(time.RFC3339) || projected.Age == nil {
		t.Fatalf("projected host stateSince = %q age=%v, want %v", projected.Since, projected.Age, projection.Since)
	}
	job := rows[jobHost]
	if job.Since == "" || job.Age == nil || *job.Age < int64(80*60) || *job.Age > int64(100*60) {
		t.Fatalf("job fallback = %q age=%v, want about %v", job.Since, job.Age, jobAt)
	}
	seen := rows[seenHost]
	if seen.Since == "" || seen.Age == nil || *seen.Age < int64(110*60) || *seen.Age > int64(130*60) {
		t.Fatalf("lastSeen fallback = %q age=%v, want about %v", seen.Since, seen.Age, seenAt)
	}
	if empty := rows[emptyHost]; empty.Since != "" || empty.Age != nil {
		t.Fatalf("host without a source has stateSince=%q age=%v, want omitted", empty.Since, empty.Age)
	}

	// A release-filtered view is release-scoped: the projection for the
	// selected release is used, and a different release falls back.
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?releaseId="+releaseID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("filtered fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var filtered struct {
		Hosts []struct {
			HostID     string `json:"hostId"`
			StateSince string `json:"stateSince"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &filtered); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range filtered.Hosts {
		if h.HostID == projectedHost {
			found = true
			if h.StateSince != projection.Since.Format(time.RFC3339) {
				t.Fatalf("filtered stateSince = %q, want %q", h.StateSince, projection.Since.Format(time.RFC3339))
			}
		}
	}
	if !found {
		t.Fatalf("projected host missing from the release-filtered fleet")
	}
}

// O3.2: the flow and transitions APIs read the ledger, reject unknown/closed
// releases and bad windows, and never write.
func TestReleaseFlowAndTransitionsAPI(t *testing.T) {
	srv := integrationServer(t)
	entryID := "flow-api-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})
	hostA := "flow-api-a-" + uuid.NewString()
	hostB := "flow-api-b-" + uuid.NewString()
	cleanupProjectionHost(t, srv, hostA)
	cleanupProjectionHost(t, srv, hostB)

	day1 := time.Now().UTC().AddDate(0, 0, -2).Truncate(24 * time.Hour).Add(10 * time.Hour)
	day2 := day1.AddDate(0, 0, 1)
	day3 := day2.AddDate(0, 0, 1)
	seed := func(hostID, from, to string, at time.Time, reason string) {
		t.Helper()
		if _, err := srv.DB.Pool.Exec(context.Background(), `
			INSERT INTO rm.host_state_transition
				(host_id, release_id, from_state, to_state, at, reason, plan_digest, source)
			VALUES ($1,$2,$3,$4,$5,$6,NULL,'backfill')`,
			hostID, releaseID, from, to, at, reason); err != nil {
			t.Fatal(err)
		}
	}
	seed(hostA, "missing", "installing", day1, "start")
	seed(hostA, "installing", "satisfied", day1.Add(time.Hour), "aligned")
	seed(hostA, "satisfied", "failed", day2, "exec-failed")
	seed(hostA, "failed", "satisfied", day2.Add(time.Hour), "retry")
	seed(hostA, "satisfied", "missing", day3, "stale")
	seed(hostB, "missing", "satisfied", day2.Add(30*time.Minute), "aligned")
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		INSERT INTO rm.host_state_current (host_id, release_id, state, since, updated_at)
		VALUES ($1,$2,'missing',$3,$3), ($4,$2,'satisfied',$5,$5)`,
		hostA, releaseID, day3, hostB, day2.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+releaseID+"/flow", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("flow: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var flow struct {
		ReleaseID string         `json:"releaseId"`
		From      string         `json:"from"`
		To        string         `json:"to"`
		Stock     map[string]int `json:"stock"`
		Flow      []struct {
			Day       string `json:"day"`
			Entered   int    `json:"entered"`
			Satisfied int    `json:"satisfied"`
			Failed    int    `json:"failed"`
			Reentered int    `json:"reentered"`
		} `json:"flow"`
		Regressions []struct {
			HostID    string `json:"hostId"`
			FromState string `json:"fromState"`
			ToState   string `json:"toState"`
		} `json:"regressions"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &flow); err != nil {
		t.Fatal(err)
	}
	if flow.ReleaseID != releaseID || len(flow.Flow) != store.DefaultReleaseFlowDays {
		t.Fatalf("flow shape = %q days=%d", flow.ReleaseID, len(flow.Flow))
	}
	if flow.Stock["missing"] != 1 || flow.Stock["satisfied"] != 1 {
		t.Fatalf("flow stock = %v", flow.Stock)
	}
	if len(flow.Regressions) != 2 {
		t.Fatalf("regressions = %+v, want 2", flow.Regressions)
	}
	if flow.Regressions[0].HostID != hostA || flow.Regressions[0].FromState != "satisfied" ||
		flow.Regressions[0].ToState != "missing" {
		t.Fatalf("newest regression = %+v", flow.Regressions[0])
	}
	today := flow.Flow[len(flow.Flow)-1]
	if today.Entered != 0 || today.Satisfied != 0 || today.Failed != 0 || today.Reentered != 1 {
		t.Fatalf("today = %+v, want one re-entry", today)
	}

	// days validation and unknown/closed releases are 400.
	for _, query := range []string{"?days=0", "?days=91", "?days=abc"} {
		if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+releaseID+"/flow"+query, nil); rr.Code != http.StatusBadRequest {
			t.Fatalf("flow%s: code=%d body=%s", query, rr.Code, rr.Body.String())
		}
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+uuid.NewString()+"/flow", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown release flow: code=%d body=%s", rr.Code, rr.Body.String())
	}
	closedRelease := openTestRelease(t, srv, nil)
	if err := srv.DB.CloseRelease(context.Background(), uuid.MustParse(closedRelease)); err != nil {
		t.Fatal(err)
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+closedRelease+"/flow", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("closed release flow: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// The host timeline is newest-first and respects limit.
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostA+"/transitions?limit=2", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("transitions: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var timeline struct {
		HostID      string `json:"hostId"`
		Transitions []struct {
			FromState string `json:"fromState"`
			ToState   string `json:"toState"`
			Source    string `json:"source"`
		} `json:"transitions"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &timeline); err != nil {
		t.Fatal(err)
	}
	if timeline.HostID != hostA || len(timeline.Transitions) != 2 {
		t.Fatalf("timeline = %+v", timeline)
	}
	if timeline.Transitions[0].ToState != "missing" || timeline.Transitions[1].ToState != "satisfied" {
		t.Fatalf("timeline order = %+v", timeline.Transitions)
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostA+"/transitions?limit=0", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("limit=0: code=%d", rr.Code)
	}
	unknown := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+uuid.NewString()+"/transitions", nil)
	if unknown.Code != http.StatusOK || !strings.Contains(unknown.Body.String(), `"transitions":[]`) {
		t.Fatalf("unknown host transitions: code=%d body=%s", unknown.Code, unknown.Body.String())
	}

	// The 200 cap is enforced even when the request asks for more.
	bulkHost := "flow-api-bulk-" + uuid.NewString()
	cleanupProjectionHost(t, srv, bulkHost)
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		INSERT INTO rm.host (host_id) VALUES ($1)`, bulkHost); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		INSERT INTO rm.host_state_transition
			(host_id, release_id, from_state, to_state, at, source)
		SELECT $1, $2, 'missing', 'satisfied', $3::timestamptz + make_interval(secs => g), 'backfill'
		FROM generate_series(1, 205) AS g`, bulkHost, releaseID, day1); err != nil {
		t.Fatal(err)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+bulkHost+"/transitions?limit=999", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &timeline); err != nil {
		t.Fatal(err)
	}
	if len(timeline.Transitions) != store.MaxHostTransitionLimit {
		t.Fatalf("cap = %d, want %d", len(timeline.Transitions), store.MaxHostTransitionLimit)
	}

	// Neither read endpoint writes.
	before := len(loadHostTransitions(t, srv, hostA))
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+releaseID+"/flow", nil); rr.Code != http.StatusOK {
		t.Fatalf("flow re-read: code=%d", rr.Code)
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostA+"/transitions", nil); rr.Code != http.StatusOK {
		t.Fatalf("transitions re-read: code=%d", rr.Code)
	}
	if after := len(loadHostTransitions(t, srv, hostA)); after != before {
		t.Fatalf("read endpoints wrote transitions: %d -> %d", before, after)
	}
}
