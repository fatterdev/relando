package httpserver

// O2.2: nextaction-v1 through the Fleet read model. The test seeds one open
// release per selection branch and exercises every next-action code and
// attention reason through GET /fleet and /fleet/stream. It also pins the
// read-only invariant (I4): the Fleet pass never writes jobs, intents, health,
// collection state, host locks, or audit rows.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const o2NextActionPackID = "ext.it.nextaction"

type o2NextActionFixture struct {
	base          int
	policyValue   int
	mainRelease   string
	policyRelease string
	hosts         map[string]string
	entries       map[string]string
}

func o2NextActionStateDoc(shared int, agent string, withEndpoint bool) json.RawMessage {
	doc := map[string]any{
		// The fleet-operations fixture is pinned to the pre-M6 Agent contract
		// (probeApi 2); collection is covered by its own C5 tests.
		"reportedAt":        "2026-11-17T00:00:00Z",
		"probeApi":          2,
		"vocabularyVersion": matcher.VocabularyVersion,
		"dimensions":        map[string]any{"sql.shared": shared, "agent": agent},
	}
	if withEndpoint {
		doc["endpoints"] = []any{map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"}}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic("o2 next action state: " + err.Error())
	}
	return raw
}

func o2PublishEntry(t *testing.T, srv *Server, entryID string, when, requires map[string]any, start string, priority int) {
	t.Helper()
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     when,
		"requiresDoc": requires,
		"advancesDoc": map[string]any{},
		"offerMode":   "when_required",
		"startMode":   start,
		"priority":    priority,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "o2-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish %s: code=%d body=%s", entryID, rr.Code, rr.Body.String())
	}
}

func o2OpenRelease(t *testing.T, srv *Server, label string, policyDoc map[string]any, requirements []map[string]any) string {
	t.Helper()
	body := map[string]any{
		"label":        label,
		"createdBy":    "o2-integration",
		"policyDoc":    policyDoc,
		"requirements": requirements,
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create release %s: code=%d body=%s", label, rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("create release body: %v", err)
	}
	id, _ := created["releaseId"].(string)
	if id == "" {
		t.Fatalf("create release %s: missing releaseId: %v", label, created)
	}
	return id
}

func seedO2NextActionFixture(t *testing.T, srv *Server) o2NextActionFixture {
	t.Helper()
	ctx := context.Background()

	// A unique sql.shared band keeps the fixture's releases from matching hosts
	// owned by other tests in the same database.
	base := 700000 + int(uuid.New().ID()%1000)*100
	f := o2NextActionFixture{
		base:        base,
		policyValue: base + 9999,
		hosts:       map[string]string{},
		entries:     map[string]string{},
	}
	for role := range map[string]struct{}{
		"pending": {}, "failed": {}, "stale": {}, "collecting": {},
		"ineligible": {}, "queued": {}, "satisfied": {}, "missing": {}, "policy": {},
	} {
		f.hosts[role] = "o2-na-" + role + "-" + uuid.NewString()
	}
	for role := range map[string]struct{}{
		"pending": {}, "failed": {}, "stale": {}, "collecting": {},
		"ineligible": {}, "queued": {}, "policy": {},
	} {
		f.entries[role] = "o2.na." + role + "." + uuid.NewString()
	}

	cleanup := func() {
		cleanupCtx := context.Background()
		for _, releaseID := range []string{f.mainRelease, f.policyRelease} {
			if releaseID == "" {
				continue
			}
			if parsed, err := uuid.Parse(releaseID); err == nil {
				_ = srv.DB.CloseRelease(cleanupCtx, parsed)
			}
		}
		hostIDs := make([]string, 0, len(f.hosts))
		for _, hostID := range f.hosts {
			hostIDs = append(hostIDs, hostID)
		}
		entryIDs := make([]string, 0, len(f.entries))
		for _, entryID := range f.entries {
			entryIDs = append(entryIDs, entryID)
		}
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `
			DELETE FROM rm.audit_event
			WHERE subject = ANY($1::text[])
			   OR actor = 'o2-integration'
			   OR payload->>'hostId' = ANY($1::text[])`, hostIDs)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.operator_action WHERE subject_id = ANY($1::text[])`, hostIDs)
		for _, hostID := range hostIDs {
			for _, table := range []string{
				"rm.host_journal", "rm.install_job", "rm.ops_job",
				"rm.host_supply_lock", "rm.host_collection_state", "rm.host_health",
			} {
				_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM `+table+` WHERE host_id = $1`, hostID)
			}
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id = $1`, hostID)
		}
		if len(entryIDs) > 0 {
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, entryIDs)
		}
	}
	t.Cleanup(cleanup)
	cleanup()

	seedProbeProvider(t, srv, o2NextActionPackID)

	whenEq := func(value int) map[string]any {
		return map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": value}}}
	}
	o2PublishEntry(t, srv, f.entries["pending"], whenEq(base+1), map[string]any{}, "unattended_after_confirm", 10)
	o2PublishEntry(t, srv, f.entries["failed"], whenEq(base+2), map[string]any{}, "unattended_after_confirm", 11)
	o2PublishEntry(t, srv, f.entries["stale"], whenEq(base+3), map[string]any{}, "unattended", 12)
	o2PublishEntry(t, srv, f.entries["collecting"], map[string]any{"all": []any{
		map[string]any{"dim": "sql.shared", "op": "eq", "value": base + 4},
		map[string]any{"dim": "db.engine.version", "op": "gte", "value": "16.0"},
	}}, map[string]any{}, "unattended", 13)
	o2PublishEntry(t, srv, f.entries["ineligible"], whenEq(base+5), map[string]any{"all": []any{
		map[string]any{"dim": "agent", "op": "gte", "value": "9.0"},
	}}, "unattended", 14)
	o2PublishEntry(t, srv, f.entries["queued"], whenEq(base+6), map[string]any{}, "unattended_after_confirm", 15)
	o2PublishEntry(t, srv, f.entries["policy"], whenEq(f.policyValue), map[string]any{}, "unattended", 16)

	// The policy release is older and predicate-true only for the policy host;
	// every other host selects the younger main release. canaryPercent 1 lets
	// the test choose a host outside the deterministic canary cohort.
	f.policyRelease = o2OpenRelease(t, srv, "o2-na-policy-"+uuid.NewString()[:8],
		map[string]any{"canaryPercent": 1},
		[]map[string]any{
			{"predicateDoc": whenEq(f.policyValue), "label": "target-state"},
			{"catalogEntryId": f.entries["policy"]},
		})
	f.mainRelease = o2OpenRelease(t, srv, "o2-na-main-"+uuid.NewString()[:8],
		map[string]any{"canaryPercent": 100},
		[]map[string]any{
			{"predicateDoc": map[string]any{"all": []any{
				map[string]any{"dim": "sql.shared", "op": "gte", "value": base},
				map[string]any{"dim": "sql.shared", "op": "lt", "value": base + 100},
			}}, "label": "target-state"},
			{"catalogEntryId": f.entries["pending"]},
			{"catalogEntryId": f.entries["failed"]},
			{"catalogEntryId": f.entries["stale"]},
			{"catalogEntryId": f.entries["collecting"]},
			{"catalogEntryId": f.entries["ineligible"]},
			{"catalogEntryId": f.entries["queued"]},
		})

	for role, shared := range map[string]int{
		"pending": base + 1, "failed": base + 2, "stale": base + 3,
		"collecting": base + 4, "ineligible": base + 5, "queued": base + 6,
		"satisfied": base + 7,
	} {
		agent := "8.73"
		if role == "ineligible" {
			agent = "8.60"
		}
		if err := srv.DB.UpsertHostState(ctx, f.hosts[role], o2NextActionStateDoc(shared, agent, role == "collecting")); err != nil {
			t.Fatalf("seed %s host: %v", role, err)
		}
	}
	// A host that never reported: liveness never, state missing.
	if _, err := srv.DB.Pool.Exec(ctx, `INSERT INTO rm.host (host_id, display_name) VALUES ($1, $1)`, f.hosts["missing"]); err != nil {
		t.Fatalf("seed missing host: %v", err)
	}
	// The stale host keeps an old report timestamp; the projection flags stale
	// and derives silent liveness.
	if _, err := srv.DB.Pool.Exec(ctx, `UPDATE rm.host SET last_seen_at = '2020-01-01T00:00:00Z' WHERE host_id = $1`, f.hosts["stale"]); err != nil {
		t.Fatalf("age stale host: %v", err)
	}

	// A policy host outside the 1% canary cohort. HostInCanary is the same
	// deterministic cohort rule the fleet pass uses.
	for policy.HostInCanary(f.policyRelease, f.hosts["policy"], 1) {
		f.hosts["policy"] = "o2-na-policy-" + uuid.NewString()
	}
	if err := srv.DB.UpsertHostState(ctx, f.hosts["policy"], o2NextActionStateDoc(f.policyValue, "8.73", false)); err != nil {
		t.Fatalf("seed policy host: %v", err)
	}

	// Confirm the failed and queued hosts so their intents/jobs exist; the
	// pending host stays unconfirmed.
	o2ConfirmHost(t, srv, f.hosts["failed"])
	o2ConfirmHost(t, srv, f.hosts["queued"])
	exitCode := 7
	failure := "o2 failure"
	o2TransitionJob(t, srv, f.hosts["failed"], f.entries["failed"], "failed", &exitCode, &failure)

	// Age the queued host's job and acknowledged intent so jobStuck,
	// progressStuck and actionStuck are all true on the same row.
	if _, err := srv.DB.Pool.Exec(ctx, `
		UPDATE rm.install_job SET updated_at = '2020-01-01T00:00:00Z'
		WHERE host_id = $1`, f.hosts["queued"]); err != nil {
		t.Fatalf("age queued job: %v", err)
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		UPDATE rm.operator_action
		SET requested_at = '2020-01-01T00:00:00Z', ack_at = '2020-01-01T00:00:00Z'
		WHERE subject_id = $1 AND status = 'acknowledged'`, f.hosts["queued"]); err != nil {
		t.Fatalf("age queued intent: %v", err)
	}

	srv.invalidateFleetCache()
	return f
}

func o2ConfirmHost(t *testing.T, srv *Server, hostID string) {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/plan/confirm", map[string]any{})
	if rr.Code != http.StatusOK {
		t.Fatalf("confirm %s: code=%d body=%s", hostID, rr.Code, rr.Body.String())
	}
}

func o2JobID(t *testing.T, srv *Server, hostID, entryID string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := srv.DB.Pool.QueryRow(context.Background(),
		`SELECT job_id FROM rm.install_job WHERE host_id=$1 AND entry_id=$2 AND state='queued'`,
		hostID, entryID).Scan(&id); err != nil {
		t.Fatalf("job id %s/%s: %v", hostID, entryID, err)
	}
	return id
}

func o2TransitionJob(t *testing.T, srv *Server, hostID, entryID, toState string, exitCode *int, errMsg *string) {
	t.Helper()
	body := map[string]any{
		"toState":       toState,
		"transitionId":  uuid.NewString(),
		"rebootPending": false,
	}
	if exitCode != nil {
		body["exitCode"] = *exitCode
	}
	if errMsg != nil {
		body["errorMessage"] = *errMsg
	}
	rr := authedJSON(t, srv, http.MethodPost,
		fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", hostID, o2JobID(t, srv, hostID, entryID).String()), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("transition %s %s -> %s: code=%d body=%s", hostID, entryID, toState, rr.Code, rr.Body.String())
	}
}

func o2FleetRows(t *testing.T, doc map[string]any) map[string]map[string]any {
	t.Helper()
	raw, ok := doc["hosts"].([]any)
	if !ok {
		t.Fatalf("fleet doc has no hosts array: %v", doc)
	}
	out := map[string]map[string]any{}
	for _, item := range raw {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("fleet row is not an object: %v", item)
		}
		hostID, _ := row["hostId"].(string)
		if hostID != "" {
			out[hostID] = row
		}
	}
	return out
}

func o2Attention(t *testing.T, row map[string]any) []string {
	t.Helper()
	raw, ok := row["attentionReasons"].([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

type o2NextActionWant struct {
	code      string
	priority  int
	reason    string
	attention []string
}

func o2AssertNextAction(t *testing.T, row map[string]any, want o2NextActionWant) {
	t.Helper()
	gotCode, _ := row["nextAction"].(string)
	if gotCode != want.code {
		t.Fatalf("nextAction = %q, want %q (row %v)", gotCode, want.code, row)
	}
	gotPriority := int(row["nextActionPriority"].(float64))
	if gotPriority != want.priority {
		t.Fatalf("nextActionPriority = %d, want %d (row %v)", gotPriority, want.priority, row)
	}
	if want.reason != "" {
		gotReason, _ := row["nextActionReason"].(string)
		if gotReason != want.reason {
			t.Fatalf("nextActionReason = %q, want %q", gotReason, want.reason)
		}
	}
	gotAttention := o2Attention(t, row)
	if !reflect.DeepEqual(gotAttention, want.attention) {
		t.Fatalf("attentionReasons = %v, want %v", gotAttention, want.attention)
	}
	since, _ := row["nextActionSince"].(string)
	if since == "" {
		t.Fatalf("nextActionSince is absent: %v", row)
	}
	if _, err := time.Parse(time.RFC3339, since); err != nil {
		t.Fatalf("nextActionSince %q is not RFC3339: %v", since, err)
	}
}

func TestFleetNextActionIntegration(t *testing.T) {
	srv := integrationServer(t)
	f := seedO2NextActionFixture(t, srv)

	// A legacy host supply-lock row must keep working and must never be
	// rewritten by a Fleet read (I4).
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		INSERT INTO rm.host_supply_lock (host_id, lock_digest, updated_at)
		VALUES ($1, 'sha256:legacy-lock', '2020-01-01T00:00:00Z')
		ON CONFLICT (host_id) DO UPDATE SET lock_digest = EXCLUDED.lock_digest, updated_at = EXCLUDED.updated_at`,
		f.hosts["pending"]); err != nil {
		t.Fatalf("seed legacy host lock: %v", err)
	}

	hostIDs := make([]string, 0, len(f.hosts))
	for _, hostID := range f.hosts {
		hostIDs = append(hostIDs, hostID)
	}
	snapshot := func() map[string]string {
		out := map[string]string{}
		read := func(key, sql string) {
			var value string
			if err := srv.DB.Pool.QueryRow(context.Background(), sql, hostIDs).Scan(&value); err != nil {
				t.Fatalf("snapshot %s: %v", key, err)
			}
			out[key] = value
		}
		read("locks", `SELECT coalesce(string_agg(host_id || '|' || lock_digest || '|' || updated_at::text, ',' ORDER BY host_id), '')
			FROM rm.host_supply_lock WHERE host_id = ANY($1::text[])`)
		read("actions", `SELECT coalesce(string_agg(action_id::text || '|' || status || '|' || requested_at::text, ',' ORDER BY action_id), '')
			FROM rm.operator_action WHERE subject_id = ANY($1::text[])`)
		read("audit", `SELECT count(*)::text FROM rm.audit_event
			WHERE subject = ANY($1::text[]) OR payload->>'hostId' = ANY($1::text[])`)
		read("hosts", `SELECT coalesce(string_agg(host_id || '|' || coalesce(last_seen_at::text, ''), ',' ORDER BY host_id), '')
			FROM rm.host WHERE host_id = ANY($1::text[])`)
		read("jobs", `SELECT coalesce(string_agg(job_id::text || '|' || state || '|' || updated_at::text, ',' ORDER BY job_id), '')
			FROM rm.install_job WHERE host_id = ANY($1::text[])`)
		read("health", `SELECT count(*)::text FROM rm.host_health WHERE host_id = ANY($1::text[])`)
		read("collection", `SELECT count(*)::text FROM rm.host_collection_state WHERE host_id = ANY($1::text[])`)
		read("state", `SELECT coalesce(string_agg(host_id || '|' || state || '|' || release_id || '|' || since::text, ',' ORDER BY host_id), '')
			FROM rm.host_state_current WHERE host_id = ANY($1::text[])`)
		read("transitions", `SELECT count(*)::text FROM rm.host_state_transition WHERE host_id = ANY($1::text[])`)
		return out
	}

	before := snapshot()
	doc := getFleetOpsJSON(t, srv, "/api/rm/v1/fleet")
	streamDoc := fleetOpsStreamFirstFrame(t, srv)
	after := snapshot()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("GET /fleet or /fleet/stream wrote state:\nbefore %v\nafter  %v", before, after)
	}

	rows := o2FleetRows(t, doc)
	want := map[string]o2NextActionWant{
		"pending": {
			code: "confirm-plan", priority: 70,
			reason:    "plan requires operator confirmation",
			attention: []string{"unknown"},
		},
		"failed": {
			code: "review-failure", priority: 90,
			reason: "latest job failed; review the failure: o2 failure",
			// O4 keeps the failed host visible while it waits in retry backoff:
			// the failure is the primary action, and the backoff is a policy
			// signal alongside it.
			attention: []string{"failed", "policy", "unknown"},
		},
		"stale": {
			code: "investigate-stale", priority: 80,
			reason:    "host is stale and the agent is not reporting; investigate the host",
			attention: []string{"stale"},
		},
		"collecting": {
			code: "collect-inputs", priority: 60,
			reason:    "collecting required host inputs: collecting db.engine.version@ep1 (missing)",
			attention: []string{"collecting", "unknown"},
		},
		"ineligible": {
			code: "fix-eligibility", priority: 50,
			reason:    "host is ineligible: " + f.entries["ineligible"] + ": requires not satisfied",
			attention: []string{"ineligible", "unknown"},
		},
		"queued": {
			code: "wait-agent", priority: 30,
			reason: "job active and plan confirmed; waiting for the agent",
			attention: []string{
				"jobStuck", "progressStuck", "actionStuck", "openAction", "unknown",
			},
		},
		"satisfied": {
			code: "none", priority: 0,
			reason:    "cannot determine the next action; unknown facts: liveness",
			attention: []string{"unknown"},
		},
		"missing": {
			code: "investigate-stale", priority: 80,
			reason:    "agent has never reported; investigate the host",
			attention: []string{},
		},
		"policy": {
			code: "review-policy", priority: 40,
			reason:    "release policy limits progress: canary rollout",
			attention: []string{"policy", "unknown"},
		},
	}
	for role, expected := range want {
		row, ok := rows[f.hosts[role]]
		if !ok {
			t.Fatalf("%s host %s is missing from /fleet", role, f.hosts[role])
		}
		t.Run(role, func(t *testing.T) {
			o2AssertNextAction(t, row, expected)
		})
	}

	// nextActionSince uses the spec §5.4 fallback chain: the oldest
	// non-terminal job, then lastSeenAt, then the request time.
	queuedSince, _ := rows[f.hosts["queued"]]["nextActionSince"].(string)
	if queuedSince != "2020-01-01T00:00:00Z" {
		t.Fatalf("queued nextActionSince = %q, want the oldest job updatedAt", queuedSince)
	}
	staleSince, _ := rows[f.hosts["stale"]]["nextActionSince"].(string)
	if staleSince != "2020-01-01T00:00:00Z" {
		t.Fatalf("stale nextActionSince = %q, want lastSeenAt", staleSince)
	}
	now := time.Now().UTC()
	for _, role := range []string{"pending", "failed", "collecting", "ineligible", "satisfied", "missing", "policy"} {
		raw, _ := rows[f.hosts[role]]["nextActionSince"].(string)
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			t.Fatalf("%s nextActionSince %q: %v", role, raw, err)
		}
		if delta := now.Sub(at); delta < -10*time.Second || delta > 30*time.Second {
			t.Fatalf("%s nextActionSince %q is not near the request time (%s)", role, raw, delta)
		}
		if at.Location() != time.UTC {
			t.Fatalf("%s nextActionSince is not UTC: %s", role, at.Location())
		}
	}

	// O3 wiring: a durable projection that describes this exact row supplies
	// nextActionSince (stateSince), so the action's since agrees with the row's
	// state age instead of the job fallback.
	projectionAt := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	if _, err := srv.DB.RecordHostProjection(context.Background(), store.HostProjectionInput{
		HostID: f.hosts["queued"], ReleaseID: f.mainRelease, State: "queued",
		Reason: "", PlanDigest: "", Source: "report", At: projectionAt,
	}); err != nil {
		t.Fatalf("record queued host projection: %v", err)
	}
	projectedRows := o2FleetRows(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet"))
	projectedQueued := projectedRows[f.hosts["queued"]]
	if got, _ := projectedQueued["nextActionSince"].(string); got != "2026-11-20T00:00:00Z" {
		t.Fatalf("projected nextActionSince = %q, want the O3 stateSince", got)
	}
	if got, _ := projectedQueued["stateSince"].(string); got != "2026-11-20T00:00:00Z" {
		t.Fatalf("row stateSince = %q, want the O3 projection", got)
	}
	if _, ok := projectedQueued["stateAgeSeconds"].(float64); !ok {
		t.Fatalf("row stateAgeSeconds is missing: %v", projectedQueued)
	}

	// A projection for a different release does not describe this row: both the
	// O3 state age and the O2 nextActionSince fall back to the oldest active job.
	if _, err := srv.DB.RecordHostProjection(context.Background(), store.HostProjectionInput{
		HostID: f.hosts["queued"], ReleaseID: f.policyRelease, State: "queued",
		Reason: "", PlanDigest: "", Source: "report", At: projectionAt.Add(time.Hour),
	}); err != nil {
		t.Fatalf("record mismatched host projection: %v", err)
	}
	mismatchedRows := o2FleetRows(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet"))
	mismatchedQueued := mismatchedRows[f.hosts["queued"]]
	if got, _ := mismatchedQueued["nextActionSince"].(string); got != "2020-01-01T00:00:00Z" {
		t.Fatalf("mismatched nextActionSince = %q, want the job fallback", got)
	}
	if got, _ := mismatchedQueued["stateSince"].(string); got != "2020-01-01T00:00:00Z" {
		t.Fatalf("mismatched row stateSince = %q, want the job fallback", got)
	}

	// The stream is the same projection as /fleet (timestamps aside).
	streamRows := o2FleetRows(t, streamDoc)
	for role, expected := range want {
		streamRow, ok := streamRows[f.hosts[role]]
		if !ok {
			t.Fatalf("%s host is missing from /fleet/stream", role)
		}
		fleetRow := rows[f.hosts[role]]
		for _, field := range []string{"nextAction", "nextActionReason", "nextActionPriority"} {
			if !reflect.DeepEqual(streamRow[field], fleetRow[field]) {
				t.Fatalf("%s stream %s = %v, want %v", role, field, streamRow[field], fleetRow[field])
			}
		}
		if !reflect.DeepEqual(o2Attention(t, streamRow), expected.attention) {
			t.Fatalf("%s stream attention = %v, want %v", role, o2Attention(t, streamRow), expected.attention)
		}
	}

	// A release-filtered view keeps the projection, computed against the
	// selected release, and still omits the row's per-host releaseId.
	filtered := o2FleetRows(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet?releaseId="+f.policyRelease))
	policyRow, ok := filtered[f.hosts["policy"]]
	if !ok {
		t.Fatalf("policy host is missing from the release-filtered view")
	}
	o2AssertNextAction(t, policyRow, want["policy"])
	if _, present := policyRow["releaseId"]; present {
		t.Fatalf("release-filtered row must omit releaseId: %v", policyRow)
	}
	pendingFiltered, ok := filtered[f.hosts["pending"]]
	if !ok {
		t.Fatalf("pending host is missing from the release-filtered view")
	}
	if code, _ := pendingFiltered["nextAction"].(string); code != "fix-eligibility" {
		t.Fatalf("pending host under the policy release nextAction = %q, want fix-eligibility", code)
	}

	mainFiltered := o2FleetRows(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet?releaseId="+f.mainRelease))
	if code, _ := mainFiltered[f.hosts["policy"]]["nextAction"].(string); code != "fix-eligibility" {
		t.Fatalf("policy host under the main release nextAction = %q, want fix-eligibility", code)
	}
	if code, _ := mainFiltered[f.hosts["pending"]]["nextAction"].(string); code != "confirm-plan" {
		t.Fatalf("pending host under the main release nextAction = %q, want confirm-plan", code)
	}

	// An unknown release filter is a read of an empty release set (the Fleet
	// endpoint accepts any UUID; the per-host ?release= override is the strict
	// selector). No host has a plan, so no host has an action.
	unknownFiltered := o2FleetRows(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet?releaseId="+uuid.NewString()))
	if code, _ := unknownFiltered[f.hosts["pending"]]["nextAction"].(string); code != "none" {
		t.Fatalf("unknown release filter pending nextAction = %q, want none", code)
	}

	// The legacy lock is intact and did not change the projection.
	var legacyDigest string
	if err := srv.DB.Pool.QueryRow(context.Background(),
		`SELECT lock_digest FROM rm.host_supply_lock WHERE host_id=$1`, f.hosts["pending"]).Scan(&legacyDigest); err != nil {
		t.Fatalf("read legacy lock: %v", err)
	}
	if legacyDigest != "sha256:legacy-lock" {
		t.Fatalf("legacy lock digest = %q, want sha256:legacy-lock", legacyDigest)
	}
}
