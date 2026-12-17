package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// duePlanLen and the other helpers below reuse dueDoc from
// fleet_cache_integration_test.go.
func duePlanLen(due map[string]any) int {
	raw, _ := due["plan"].([]any)
	return len(raw)
}

func dueIneligibleReasons(due map[string]any) []string {
	raw, _ := due["ineligible"].([]any)
	out := []string{}
	for _, item := range raw {
		m, _ := item.(map[string]any)
		if reason, ok := m["reason"].(string); ok {
			out = append(out, reason)
		}
	}
	return out
}

func firstInstallJobID(t *testing.T, due map[string]any) string {
	t.Helper()
	jobs, _ := due["installJobs"].([]any)
	if len(jobs) == 0 {
		t.Fatalf("no install jobs in due: %v", due)
	}
	m, _ := jobs[0].(map[string]any)
	id, _ := m["jobId"].(string)
	if id == "" {
		t.Fatalf("install job without jobId: %v", m)
	}
	return id
}

func transitionTestJob(t *testing.T, srv *Server, hostID, jobID, toState string) {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", map[string]any{
		"toState":      toState,
		"transitionId": uuid.NewString(),
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("transition %s -> %s: code=%d body=%s", hostID, toState, rr.Code, rr.Body.String())
	}
}

func pacingFleetRowFor(t *testing.T, srv *Server, hostID, releaseFilter string) map[string]any {
	t.Helper()
	path := "/api/rm/v1/fleet"
	if releaseFilter != "" {
		path += "?releaseId=" + releaseFilter
	}
	rr := authedJSON(t, srv, http.MethodGet, path, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	for _, row := range snap.Hosts {
		if row["hostId"] == hostID {
			return row
		}
	}
	t.Fatalf("host %s missing from fleet", hostID)
	return nil
}

func pacingGauge(t *testing.T, srv *Server, releaseID string) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+releaseID+"/pacing", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("pacing gauge: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var gauge map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &gauge); err != nil {
		t.Fatal(err)
	}
	return gauge
}

func gaugeInt(t *testing.T, gauge map[string]any, key string) int {
	t.Helper()
	v, ok := gauge[key].(float64)
	if !ok {
		t.Fatalf("gauge %s = %v (%T)", key, gauge[key], gauge[key])
	}
	return int(v)
}

// TestPacingAdmissionBudgetOverrideAndRetry covers the O4 integration path
// end-to-end: the start budget defers a first start, an override admits it,
// a failure records backoff, a manual retry resets the budget, retry
// exhaustion is terminal, a live policy patch opens the gate, and the gauge,
// Fleet reasons and audit/intent records agree.
func TestPacingAdmissionBudgetOverrideAndRetry(t *testing.T) {
	srv := integrationServer(t)
	entryID := "pace-entry-" + uuid.NewString()[:8]
	v0 := int(uuid.New().ID()%100000) + 2000000
	publishTestEntryOffer(t, srv, entryID, v0, "unattended", "when_required")

	relID := openReleaseWithPolicy(t, srv, []string{entryID}, map[string]any{
		"canaryPercent": 100, "maxStartsPerDay": 1, "maxStartsPerHour": 0,
		"retryBackoffSeconds": 600, "maxAttempts": 3,
	})

	hostA := "pace-a-" + uuid.NewString()[:8]
	hostB := "pace-b-" + uuid.NewString()[:8]
	hostC := "pace-c-" + uuid.NewString()[:8]
	for _, h := range []string{hostA, hostB, hostC} {
		putTestState(t, srv, h, v0)
	}

	// A is the first start: admitted, with an install job associated to the
	// release.
	dueA := dueDoc(t, srv, hostA)
	if duePlanLen(dueA) != 1 {
		t.Fatalf("host A plan = %v, want 1 step", dueA["plan"])
	}
	jobA := firstInstallJobID(t, dueA)
	jobsA, _ := dueA["installJobs"].([]any)
	jobARow, _ := jobsA[0].(map[string]any)
	if jobARow["releaseId"] != relID {
		t.Fatalf("job A releaseId = %v, want %s", jobARow["releaseId"], relID)
	}

	gauge := pacingGauge(t, srv, relID)
	if gaugeInt(t, gauge, "startsToday") != 0 || gaugeInt(t, gauge, "maxStartsPerDay") != 1 {
		t.Fatalf("gauge before start = %v", gauge)
	}

	// The first installing transition records the start once.
	transitionTestJob(t, srv, hostA, jobA, "installing")
	gauge = pacingGauge(t, srv, relID)
	if gaugeInt(t, gauge, "startsToday") != 1 || gaugeInt(t, gauge, "startsThisHour") != 1 {
		t.Fatalf("gauge after start = %v", gauge)
	}

	// B is a first start behind a full budget: no executable plan, explicit
	// pacing reason, and no install job.
	dueB := dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 0 {
		t.Fatalf("host B plan = %v, want empty", dueB["plan"])
	}
	if reasons := dueIneligibleReasons(dueB); len(reasons) != 1 || !strings.Contains(reasons[0], "pacing") {
		t.Fatalf("host B ineligible = %v, want a pacing reason", reasons)
	}
	if jobs, _ := dueB["installJobs"].([]any); len(jobs) != 0 {
		t.Fatalf("paced host B has install jobs: %v", jobs)
	}
	rowB := pacingFleetRowFor(t, srv, hostB, relID)
	if rowB["state"] != "ineligible" || rowB["policyReason"] != "pacing" {
		t.Fatalf("fleet B = state %v policy %v, want ineligible/pacing", rowB["state"], rowB["policyReason"])
	}
	if !strings.Contains(rowB["reason"].(string), "pacing") {
		t.Fatalf("fleet B reason = %v", rowB["reason"])
	}
	if gaugeInt(t, gauge, "deferredHosts") < 1 {
		t.Fatalf("gauge deferredHosts = %v, want >= 1", gauge["deferredHosts"])
	}

	// A duplicate installing report (new transition id, same state) must not
	// double-count.
	transitionTestJob(t, srv, hostA, jobA, "installing")
	gauge = pacingGauge(t, srv, relID)
	if gaugeInt(t, gauge, "startsToday") != 1 {
		t.Fatalf("duplicate installing incremented the start count: %v", gauge)
	}

	// C is still a first start behind the full budget.
	if dueC := dueDoc(t, srv, hostC); duePlanLen(dueC) != 0 {
		t.Fatalf("host C plan = %v, want empty", dueC["plan"])
	}

	// An unknown host is a 404, never an orphan override row.
	missingHost := "pace-missing-" + uuid.NewString()[:8]
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+missingHost+"/overrides", map[string]any{
		"kind": "pacing", "reason": "no such host", "releaseId": relID,
	})
	if rr.Code != http.StatusNotFound {
		t.Fatalf("override on an unknown host: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// An operator override admits B despite the exhausted budget, and is
	// visible without a policy reason (it must not read as review-policy).
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostB+"/overrides", map[string]any{
		"kind": "pacing", "reason": "maintenance window", "releaseId": relID,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if created["releaseId"] != relID || created["kind"] != "pacing" {
		t.Fatalf("override response = %v", created)
	}
	if created["actionId"] == nil || created["actionId"] == "" {
		t.Fatalf("override without an O1 intent id: %v", created)
	}

	dueB = dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 1 {
		t.Fatalf("overridden host B plan = %v, want 1 step", dueB["plan"])
	}
	jobB := firstInstallJobID(t, dueB)
	rowB = pacingFleetRowFor(t, srv, hostB, relID)
	if rowB["overrideKind"] != "pacing" || rowB["overrideReason"] != "maintenance window" {
		t.Fatalf("fleet B override = %v / %v", rowB["overrideKind"], rowB["overrideReason"])
	}
	if rowB["policyReason"] != nil {
		t.Fatalf("an admitted override set policyReason=%v", rowB["policyReason"])
	}

	// B starts under the override, then the override is removed. Removing it
	// is idempotent and audited; the start association keeps B mid-release.
	transitionTestJob(t, srv, hostB, jobB, "installing")
	rr = authedJSON(t, srv, http.MethodDelete, "/api/rm/v1/hosts/"+hostB+"/overrides/pacing?release="+relID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var deleted map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &deleted)
	if deleted["deleted"] != true {
		t.Fatalf("delete override = %v", deleted)
	}
	rr = authedJSON(t, srv, http.MethodDelete, "/api/rm/v1/hosts/"+hostB+"/overrides/pacing?release="+relID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("second delete override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var secondDelete map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &secondDelete)
	if secondDelete["deleted"] != false {
		t.Fatalf("second delete override = %v, want deleted=false", secondDelete)
	}

	// B is a started host: without the override it is admitted mid-release
	// even though the first-start budget is exhausted.
	dueB = dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 1 {
		t.Fatalf("started host B after override removal plan = %v, want 1 step", dueB["plan"])
	}

	// Failing B records one retry failure with the fixed delay, and the next
	// /due is deferred by backoff (fresh read, no cache wait).
	transitionTestJob(t, srv, hostB, jobB, "failed")
	dueB = dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 0 {
		t.Fatalf("backoff host B plan = %v, want empty", dueB["plan"])
	}
	if reasons := dueIneligibleReasons(dueB); len(reasons) != 1 || !strings.Contains(reasons[0], "backoff") {
		t.Fatalf("host B ineligible = %v, want a backoff reason", reasons)
	}
	if row := pacingFleetRowFor(t, srv, hostB, relID); row["policyReason"] != "backoff" {
		t.Fatalf("fleet B policyReason = %v, want backoff", row["policyReason"])
	}

	// A manual retry (queued from failed) resets the retry state; B is a
	// started host and is admitted again without consuming another start.
	transitionTestJob(t, srv, hostB, jobB, "queued")
	dueB = dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 1 {
		t.Fatalf("manual retry host B plan = %v, want 1 step", dueB["plan"])
	}

	// Exhaust the attempt budget directly (the transition path increments one
	// per failure); retry-exhausted is terminal and checked before backoff.
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		at := time.Now().UTC().Add(-time.Duration(10-i) * time.Minute)
		if _, err := srv.DB.RecordRetryFailure(ctx, hostB, relID, at, uuid.New(), at.Add(600*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	dueB = dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 0 {
		t.Fatalf("exhausted host B plan = %v, want empty", dueB["plan"])
	}
	if reasons := dueIneligibleReasons(dueB); len(reasons) != 1 || !strings.Contains(reasons[0], "retry-exhausted") {
		t.Fatalf("host B ineligible = %v, want retry-exhausted", reasons)
	}

	var auditCount int
	if err := srv.DB.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event WHERE action='host.override' AND subject=$1`, hostB).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 3 {
		t.Fatalf("host.override audit rows = %d, want 3 (store + 2 deletes)", auditCount)
	}
	var intentCount int
	if err := srv.DB.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.operator_action
		WHERE kind='host.override' AND subject_id=$1 AND status='completed' AND outcome='stored'`, hostB).Scan(&intentCount); err != nil {
		t.Fatal(err)
	}
	if intentCount != 3 {
		t.Fatalf("host.override completed intents = %d, want 3", intentCount)
	}

	// A live policy patch opens the gate for C; the plan digest is the same as
	// A's (admission changes the campaign, never the plan shape/digest).
	patch := authedJSON(t, srv, http.MethodPatch, "/api/rm/v1/releases/"+relID+"/policy", map[string]any{
		"policyDoc": map[string]any{
			"canaryPercent": 100, "maxStartsPerDay": 0, "maxStartsPerHour": 0,
			"retryBackoffSeconds": 600, "maxAttempts": 3,
		},
	})
	if patch.Code != http.StatusOK {
		t.Fatalf("policy patch: code=%d body=%s", patch.Code, patch.Body.String())
	}
	dueC := dueDoc(t, srv, hostC)
	if duePlanLen(dueC) != 1 {
		t.Fatalf("host C after unlimited patch plan = %v, want 1 step", dueC["plan"])
	}
	if dueC["planDigest"] != dueA["planDigest"] {
		t.Fatalf("planDigest changed under admission: A=%v C=%v", dueA["planDigest"], dueC["planDigest"])
	}

	// Invalid pacing values are 422 on the patch, never a silent default.
	bad := authedJSON(t, srv, http.MethodPatch, "/api/rm/v1/releases/"+relID+"/policy", map[string]any{
		"policyDoc": map[string]any{"canaryPercent": 100, "maxStartsPerDay": -1},
	})
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid policy patch: code=%d body=%s", bad.Code, bad.Body.String())
	}

	// Unknown/closed release gauge is 400.
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+uuid.NewString()+"/pacing", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown release gauge: code=%d", rr.Code)
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relID+"/close", nil); rr.Code != http.StatusOK {
		t.Fatalf("close release: code=%d", rr.Code)
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+relID+"/pacing", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("closed release gauge: code=%d", rr.Code)
	}
}

// TestPacingIsScopedToTheSelectedRelease pins the multi-release rule: a host
// paced on the release it selected is not deferred by another release's budget,
// and the gauge counts only its own release.
func TestPacingIsScopedToTheSelectedRelease(t *testing.T) {
	srv := integrationServer(t)
	v1 := int(uuid.New().ID()%100000) + 2200000
	v2 := v1 + 1
	entry1 := "pace-scope-e1-" + uuid.NewString()[:8]
	entry2 := "pace-scope-e2-" + uuid.NewString()[:8]
	publishTestEntryOffer(t, srv, entry1, v1, "unattended", "when_required")
	publishTestEntryOffer(t, srv, entry2, v2, "unattended", "when_required")

	rel1 := openReleaseWithPolicy(t, srv, []string{entry1}, map[string]any{
		"canaryPercent": 100, "maxStartsPerDay": 1,
	})
	rel2 := openReleaseWithPolicy(t, srv, []string{entry2}, map[string]any{
		"canaryPercent": 100,
	})

	hostA := "pace-scope-a-" + uuid.NewString()[:8]
	hostB := "pace-scope-b-" + uuid.NewString()[:8]
	putTestState(t, srv, hostA, v1)
	putTestState(t, srv, hostB, v2)
	if _, err := srv.DB.RecordRolloutStart(context.Background(), "pace-scope-seed", rel1, time.Now().UTC(), uuid.New()); err != nil {
		t.Fatal(err)
	}

	dueA := dueDoc(t, srv, hostA)
	if duePlanLen(dueA) != 0 {
		t.Fatalf("host A plan = %v, want empty on its paced release", dueA["plan"])
	}
	if reasons := dueIneligibleReasons(dueA); len(reasons) != 1 || !strings.Contains(reasons[0], "pacing") {
		t.Fatalf("host A ineligible = %v, want pacing", reasons)
	}
	dueB := dueDoc(t, srv, hostB)
	if duePlanLen(dueB) != 1 {
		t.Fatalf("host B plan = %v, want 1 step on its own release", dueB["plan"])
	}

	rowA := pacingFleetRowFor(t, srv, hostA, "")
	if rowA["releaseId"] != rel1 || rowA["policyReason"] != "pacing" {
		t.Fatalf("fleet A = release %v policy %v", rowA["releaseId"], rowA["policyReason"])
	}
	rowB := pacingFleetRowFor(t, srv, hostB, "")
	if rowB["releaseId"] != rel2 || rowB["policyReason"] != nil {
		t.Fatalf("fleet B = release %v policy %v", rowB["releaseId"], rowB["policyReason"])
	}

	gauge1 := pacingGauge(t, srv, rel1)
	if gaugeInt(t, gauge1, "startsToday") != 1 || gaugeInt(t, gauge1, "deferredHosts") < 1 {
		t.Fatalf("release 1 gauge = %v", gauge1)
	}
	gauge2 := pacingGauge(t, srv, rel2)
	if gaugeInt(t, gauge2, "startsToday") != 0 || gaugeInt(t, gauge2, "deferredHosts") != 0 {
		t.Fatalf("release 2 gauge = %v", gauge2)
	}
}

// TestPacingKillSwitchKeepsCanaryAndFleetCap pins ENGINE_PACING=0 semantics:
// pacing/backoff admission is off while canary/fleetCap still apply.
func TestPacingKillSwitchKeepsCanaryAndFleetCap(t *testing.T) {
	srv := integrationServer(t)
	srv.PacingDisabled = true
	entryID := "pace-kill-entry-" + uuid.NewString()[:8]
	v0 := int(uuid.New().ID()%100000) + 2100000
	publishTestEntryOffer(t, srv, entryID, v0, "unattended", "when_required")
	relID := openReleaseWithPolicy(t, srv, []string{entryID}, map[string]any{
		"canaryPercent": 100, "fleetCap": 1, "maxStartsPerDay": 1,
	})

	hostA := "pace-kill-a-" + uuid.NewString()[:8]
	hostB := "pace-kill-b-" + uuid.NewString()[:8]
	putTestState(t, srv, hostA, v0)
	putTestState(t, srv, hostB, v0)

	// Seed one recorded start so the day budget is already exhausted. With
	// pacing enabled both hosts would be deferred; the kill switch must leave
	// only fleetCap in force.
	if _, err := srv.DB.RecordRolloutStart(context.Background(), "pace-kill-seed", relID, time.Now().UTC(), uuid.New()); err != nil {
		t.Fatal(err)
	}

	// fleetCap still admits only one of the two hosts.
	admitted, capped := 0, 0
	for _, h := range []string{hostA, hostB} {
		due := dueDoc(t, srv, h)
		switch duePlanLen(due) {
		case 1:
			admitted++
		case 0:
			capped++
		}
	}
	if admitted != 1 || capped != 1 {
		t.Fatalf("fleetCap=1 under the pacing kill switch: admitted=%d capped=%d", admitted, capped)
	}
	for _, h := range []string{hostA, hostB} {
		row := pacingFleetRowFor(t, srv, h, relID)
		if row["policyReason"] == "pacing" {
			t.Fatalf("pacing applied while ENGINE_PACING=0: %v", row)
		}
	}
}
