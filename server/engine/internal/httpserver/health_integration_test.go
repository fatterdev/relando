package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

func TestDeriveLivenessTable(t *testing.T) {
	now := time.Now().UTC()
	staleAfter := time.Hour
	fresh := now.Add(-time.Minute)
	old := now.Add(-2 * time.Hour)
	reported := now.Add(-time.Minute)
	due := now.Add(-time.Minute)

	cases := []struct {
		name     string
		health   *store.HostHealth
		observed *time.Time
		want     string
	}{
		{"never", nil, nil, livenessNever},
		{"silent both old", &store.HostHealth{ReportedAt: &old, LastDueAt: &old}, &old, livenessSilent},
		{"polling only", &store.HostHealth{LastDueAt: &due}, &old, livenessPollingOnly},
		{"live", &store.HostHealth{ReportedAt: &reported, LastDueAt: &due}, &fresh, livenessLive},
		{"old agent unknown", &store.HostHealth{LastDueAt: &due}, &fresh, livenessUnknown},
		{"observed fresh but due missing", nil, &fresh, livenessUnknown},
		{"health only", &store.HostHealth{ReportedAt: &reported}, nil, livenessSilent},
	}
	for _, tc := range cases {
		got, _ := deriveLiveness(tc.health, tc.observed, now, staleAfter)
		if got != tc.want {
			t.Errorf("%s: liveness=%q want %q", tc.name, got, tc.want)
		}
	}
}

func TestProgressProjectionStuckAndBaseline(t *testing.T) {
	now := time.Now().UTC()
	index, total := 2, 4
	oldProgress := now.Add(-2 * time.Hour)
	jobs := []map[string]any{{
		"state": "installing", "updatedAt": now.Add(-3 * time.Hour),
		"progressStepIndex": index, "progressStepTotal": total,
		"progressLabel": "entry-b", "lastProgressAt": oldProgress,
	}}
	got := progressProjection(jobs, now, 15*time.Minute)
	if got.stepIndex == nil || *got.stepIndex != 2 || got.stepTotal == nil || *got.stepTotal != 4 {
		t.Fatalf("progress index/total: %+v", got)
	}
	if got.label != "entry-b" || !got.stuck || got.ageSeconds < 3600 {
		t.Fatalf("stuck projection: %+v", got)
	}

	// No progress ever reported: the job updatedAt is the baseline.
	jobs = []map[string]any{{
		"state": "installing", "updatedAt": now.Add(-time.Hour),
	}}
	got = progressProjection(jobs, now, 15*time.Minute)
	if !got.stuck || got.stepIndex != nil || got.ageSeconds < 3500 {
		t.Fatalf("updatedAt baseline: %+v", got)
	}

	// A fresh job is not stuck.
	jobs = []map[string]any{{"state": "queued", "updatedAt": now.Add(-time.Minute)}}
	got = progressProjection(jobs, now, 15*time.Minute)
	if got.stuck {
		t.Fatalf("fresh job flagged stuck: %+v", got)
	}
}

func TestLivenessFilterParsing(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "/api/rm/v1/fleet?liveness=live,silent", nil)
	got, err := livenessFilterFromQuery(req)
	if err != nil || len(got) != 2 {
		t.Fatalf("filter: %v %v", got, err)
	}
	req, _ = http.NewRequest(http.MethodGet, "/api/rm/v1/fleet?liveness=bogus", nil)
	if _, err := livenessFilterFromQuery(req); err == nil {
		t.Fatal("unknown liveness must be rejected")
	}
}

func TestHostHealthUpsertAndLiveness(t *testing.T) {
	srv := integrationServer(t)
	hostID := "health-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 1)

	// A host with ObservedState but no heartbeat is `unknown` (old Agent), not
	// live: the Portal must not assume a health capability it did not see.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get health: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["liveness"] != livenessUnknown {
		t.Fatalf("old Agent liveness=%v want unknown", doc["liveness"])
	}

	// /due records lastDueAt; with a fresh ObservedState and a heartbeat the
	// host is `live`.
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/health", map[string]any{
		"version":        "it-1",
		"lease":          "free",
		"queueDepth":     2,
		"tickLagSeconds": 1,
		"capabilities":   map[string]any{"probeApi": 3},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("post health: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get health: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["liveness"] != livenessLive || doc["version"] != "it-1" {
		t.Fatalf("health doc: %v", doc)
	}
	if doc["queueDepth"] != float64(2) || doc["lease"] != "free" {
		t.Fatalf("health fields: %v", doc)
	}

	// Age both signals beyond the threshold -> silent.
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		UPDATE rm.host_health
		SET reported_at = now() - interval '3 days', last_due_at = now() - interval '3 days'
		WHERE host_id=$1`, hostID); err != nil {
		t.Fatalf("age health: %v", err)
	}
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`UPDATE rm.host SET last_seen_at = now() - interval '3 days' WHERE host_id=$1`, hostID); err != nil {
		t.Fatalf("age observed state: %v", err)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/health", nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &doc)
	if doc["liveness"] != livenessSilent {
		t.Fatalf("aged health liveness=%v want silent", doc["liveness"])
	}

	// A host that never reported anything is `never`.
	ghost := "ghost-health-" + uuid.NewString()[:8]
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`INSERT INTO rm.host (host_id, display_name) VALUES ($1, $2)`, ghost, ghost); err != nil {
		t.Fatalf("seed ghost: %v", err)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+ghost+"/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("ghost health: code=%d body=%s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &doc)
	if doc["liveness"] != livenessNever {
		t.Fatalf("ghost liveness=%v want never", doc["liveness"])
	}
}

func TestJobProgressValidationAndFleet(t *testing.T) {
	srv := integrationServer(t)
	hostID := "progress-host-" + uuid.NewString()[:8]
	entryID := "progress-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due struct {
		InstallJobs []struct {
			JobID string `json:"jobId"`
		} `json:"installJobs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil || len(due.InstallJobs) == 0 {
		t.Fatalf("no install job: %v %s", err, rr.Body.String())
	}
	jobID := due.InstallJobs[0].JobID
	path := "/api/rm/v1/hosts/" + hostID + "/jobs/" + jobID + "/progress"

	// Validation is fail-closed before any write.
	for _, body := range []map[string]any{
		{"stepIndex": 0, "stepTotal": 3},
		{"stepIndex": 4, "stepTotal": 3},
		{"stepIndex": 1, "stepTotal": 3, "pct": 101},
	} {
		if rr := authedJSON(t, srv, http.MethodPost, path, body); rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid progress %v: code=%d body=%s", body, rr.Code, rr.Body.String())
		}
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+uuid.NewString()+"/progress",
		map[string]any{"stepIndex": 1, "stepTotal": 1}); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown job: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// The valid update is visible on /due and the Fleet row.
	rr = authedJSON(t, srv, http.MethodPost, path, map[string]any{
		"stepIndex": 1, "stepTotal": 3, "label": entryID, "pct": 40,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("progress: code=%d body=%s", rr.Code, rr.Body.String())
	}
	// A second immediate update is rate-limited (1/2s).
	if rr := authedJSON(t, srv, http.MethodPost, path, map[string]any{"stepIndex": 2, "stepTotal": 3}); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	var dueAfter map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &dueAfter)
	jobs, _ := dueAfter["installJobs"].([]any)
	found := false
	for _, raw := range jobs {
		job, _ := raw.(map[string]any)
		if job["jobId"] == jobID {
			found = true
			if job["progressStepIndex"] != float64(1) || job["progressStepTotal"] != float64(3) {
				t.Fatalf("progress fields on /due: %v", job)
			}
		}
	}
	if !found {
		t.Fatalf("job %s missing from /due: %v", jobID, jobs)
	}

	// Age the progress and verify the Fleet row flags it stuck.
	if _, err := srv.DB.Pool.Exec(context.Background(), `
		UPDATE rm.install_job SET last_progress_at = now() - interval '2 hours' WHERE job_id=$1`, jobID); err != nil {
		t.Fatalf("age progress: %v", err)
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	var snap struct {
		Hosts []struct {
			HostID        string `json:"hostId"`
			ProgressStuck bool   `json:"progressStuck"`
			ProgressIndex *int   `json:"progressStepIndex"`
			Liveness      string `json:"liveness"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, h := range snap.Hosts {
		if h.HostID == hostID {
			found = true
			if !h.ProgressStuck {
				t.Fatalf("progress not stuck: %+v", h)
			}
			if h.ProgressIndex == nil || *h.ProgressIndex != 1 {
				t.Fatalf("fleet progress index: %+v", h)
			}
			if h.Liveness != livenessUnknown {
				t.Fatalf("liveness without heartbeat: %q", h.Liveness)
			}
		}
	}
	if !found {
		t.Fatalf("host %s missing from fleet", hostID)
	}
}

func TestFleetLivenessFilter(t *testing.T) {
	srv := integrationServer(t)
	liveHost := "live-" + uuid.NewString()[:8]
	neverHost := "never-" + uuid.NewString()[:8]
	putTestState(t, srv, liveHost, 1)
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`INSERT INTO rm.host (host_id, display_name) VALUES ($1, $2)`, neverHost, neverHost); err != nil {
		t.Fatalf("seed never host: %v", err)
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+liveHost+"/health", map[string]any{
		"lease": "free",
	}); rr.Code != http.StatusOK {
		t.Fatalf("post health: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?liveness=live", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet liveness: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID   string `json:"hostId"`
			Liveness string `json:"liveness"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	for _, h := range snap.Hosts {
		if h.Liveness != livenessLive {
			t.Fatalf("filter leaked %s=%q", h.HostID, h.Liveness)
		}
	}
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?liveness=bogus", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad liveness filter: code=%d", rr.Code)
	}
}
