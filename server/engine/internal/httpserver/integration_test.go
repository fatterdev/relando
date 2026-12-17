package httpserver

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/blob"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

func integrationServer(t *testing.T) *Server {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL unset; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	db, err := store.Connect(ctx)
	if err != nil {
		t.Skipf("database unavailable: %v", err)
	}
	t.Cleanup(db.Close)

	// SR4: the Engine main seeds the embedded floor, migrates the previous v1
	// floor and backfills the admission rows at startup. The integration server
	// performs the same idempotent startup so a clean migrated database is
	// self-contained: the observation gate and the pack publish gate require the
	// floor admission rows.
	if _, _, err := db.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed embedded catalog revision: %v", err)
	}
	if err := db.ActivateCatalogRevision(ctx, paramcatalog.EmbeddedVersion()); err != nil {
		t.Fatalf("activate the embedded v2 floor: %v", err)
	}
	if _, err := db.MigrateEmbeddedCatalogFloor(ctx); err != nil {
		t.Fatalf("migrate the catalog floor: %v", err)
	}
	if _, err := db.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("backfill parameter admissions: %v", err)
	}

	b, err := blob.Connect(ctx)
	if err != nil {
		t.Skipf("blob store unavailable: %v", err)
	}

	return New(db, b)
}

func TestFleetTicketSSE(t *testing.T) {
	srv := integrationServer(t)

	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/rm/v1/fleet/ticket", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("ticket without auth: code=%d", rr.Code)
	}

	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/ticket", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("ticket: code=%d body=%q", rr.Code, rr.Body.String())
	}
	var tk struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expiresIn"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &tk); err != nil || tk.Ticket == "" {
		t.Fatalf("ticket body: %v %q", err, rr.Body.String())
	}
	if tk.ExpiresIn <= 0 || tk.ExpiresIn > 300 {
		t.Fatalf("ticket expiresIn: %d", tk.ExpiresIn)
	}

	// Valid ticket streams the first snapshot; cancel the context after the
	// first 2s tick so the handler returns deterministically.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(2500 * time.Millisecond)
		cancel()
	}()
	req := httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet/stream?ticket="+url.QueryEscape(tk.Ticket), nil).WithContext(ctx)
	rr2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr2, req)
	if rr2.Code != http.StatusOK {
		t.Fatalf("stream with ticket: code=%d", rr2.Code)
	}
	if !strings.Contains(rr2.Body.String(), "data: ") {
		t.Fatalf("stream body without data frames: %q", rr2.Body.String())
	}

	bad := tk.Ticket[:len(tk.Ticket)-4] + "beef"
	rr3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr3, httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet/stream?ticket="+url.QueryEscape(bad), nil))
	if rr3.Code != http.StatusUnauthorized {
		t.Fatalf("tampered ticket: code=%d", rr3.Code)
	}

	rr4 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr4, httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet/stream", nil))
	if rr4.Code != http.StatusUnauthorized {
		t.Fatalf("stream without auth or ticket: code=%d", rr4.Code)
	}
}

func TestHealthzUnauthenticated(t *testing.T) {
	srv := integrationServer(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 || rr.Body.String() != "ok" {
		t.Fatalf("healthz: code=%d body=%q", rr.Code, rr.Body.String())
	}
}

func TestHostStateReadEndpoint(t *testing.T) {
	srv := integrationServer(t)
	hostID := "state-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 41)

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/state", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get state: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	dims, _ := doc["dimensions"].(map[string]any)
	if dims == nil || dims["sql.shared"] != float64(41) {
		t.Fatalf("state dimensions: %v", doc)
	}

	missing := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/absent-"+uuid.NewString()[:8]+"/state", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("absent host state: code=%d", missing.Code)
	}
}

func TestOpsListEndpoint(t *testing.T) {
	srv := integrationServer(t)
	hostID := "ops-list-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 1)

	body := map[string]any{
		"hostId":      hostID,
		"requestedBy": "http-integration",
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ops: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	opsID, _ := created["opsId"].(string)
	if opsID == "" {
		t.Fatalf("missing opsId: %v", created)
	}

	list := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/ops?limit=10", nil)
	if list.Code != http.StatusOK {
		t.Fatalf("list ops: code=%d body=%s", list.Code, list.Body.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(list.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row["opsId"] == opsID {
			found = true
			if row["createdAt"] == nil {
				t.Fatalf("row missing createdAt: %v", row)
			}
		}
	}
	if !found {
		t.Fatalf("created ops %s not in list: %v", opsID, rows)
	}

	bad := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/ops?limit=0", nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad limit: code=%d", bad.Code)
	}
}

func authedJSON(t *testing.T, srv *Server, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func publishTestEntry(t *testing.T, srv *Server, entryID string, uniqueVal int, startMode string) {
	t.Helper()
	publishTestEntryOffer(t, srv, entryID, uniqueVal, startMode, "always")
}

func publishTestEntryOffer(t *testing.T, srv *Server, entryID string, uniqueVal int, startMode, offerMode string) {
	t.Helper()
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal}}},
		"requiresDoc": map[string]any{},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   offerMode,
		"startMode":   startMode,
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != 201 {
		t.Fatalf("publish %s: code=%d body=%s", entryID, rr.Code, rr.Body.String())
	}
}

func putTestState(t *testing.T, srv *Server, hostID string, sqlShared int) {
	t.Helper()
	state := map[string]any{
		"reportedAt": "2026-09-21T00:00:00Z",
		"dimensions": map[string]any{"sql.shared": sqlShared},
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state)
	if rr.Code != 204 {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func openTestRelease(t *testing.T, srv *Server, entryIDs []string) string {
	t.Helper()
	body := map[string]any{
		"label":        "it-" + uuid.NewString()[:8],
		"createdBy":    "http-integration",
		"policyDoc":    map[string]any{"canaryPercent": 100},
		"requirements": nil,
	}
	if entryIDs != nil {
		reqs := make([]map[string]any, 0, len(entryIDs))
		for _, id := range entryIDs {
			reqs = append(reqs, map[string]any{"catalogEntryId": id})
		}
		body["requirements"] = reqs
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", body)
	if rr.Code != 201 {
		t.Fatalf("create release: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["releaseId"].(string)
	if id == "" {
		t.Fatalf("missing releaseId: %v", created)
	}
	// Close the release in cleanup: an open release matches every host, so a
	// leftover one would change the per-host release queue of later tests.
	ctx := context.Background()
	t.Cleanup(func() {
		if parsed, err := uuid.Parse(id); err == nil {
			_ = srv.DB.CloseRelease(ctx, parsed)
		}
	})
	return id
}

func TestReleaseDetailEndpoint(t *testing.T) {
	srv := integrationServer(t)
	entryID := "rel-entry-" + uuid.NewString()
	publishTestEntry(t, srv, entryID, int(uuid.New().ID()%100000)+700000, "unattended")
	releaseID := openTestRelease(t, srv, []string{entryID})

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+releaseID, nil)
	if rr.Code != 200 {
		t.Fatalf("release detail: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["label"] == "" || detail["closedAt"] != nil {
		t.Fatalf("release detail shape: %v", detail)
	}
	ids, _ := detail["entryIds"].([]any)
	if len(ids) != 1 || ids[0] != entryID {
		t.Fatalf("entryIds: %v", detail["entryIds"])
	}

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/releases/"+uuid.NewString(), nil)
	if rr.Code != 404 {
		t.Fatalf("unknown release: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestFleetReleaseIdFilter(t *testing.T) {
	srv := integrationServer(t)
	hostID := "fleet-host-" + uuid.NewString()
	entryID := "fleet-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	// when_required makes the campaign gate observable: planned only when the
	// filtered release includes the entry.
	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	putTestState(t, srv, hostID, uniqueVal) // partial: step planned
	releaseA := openTestRelease(t, srv, []string{entryID})
	releaseB := openTestRelease(t, srv, nil)

	getFleetState := func(releaseID string) string {
		t.Helper()
		path := "/api/rm/v1/fleet"
		if releaseID != "" {
			path += "?releaseId=" + releaseID
		}
		rr := authedJSON(t, srv, http.MethodGet, path, nil)
		if rr.Code != 200 {
			t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var snap struct {
			Hosts []struct {
				HostID string `json:"hostId"`
				State  string `json:"state"`
			} `json:"hosts"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
			t.Fatal(err)
		}
		for _, h := range snap.Hosts {
			if h.HostID == hostID {
				return h.State
			}
		}
		t.Fatalf("host %s missing from fleet: %s", hostID, rr.Body.String())
		return ""
	}

	if st := getFleetState(releaseA); st != "partial" {
		t.Fatalf("filtered by release A: want partial, got %s", st)
	}
	if st := getFleetState(releaseB); st != "satisfied" {
		t.Fatalf("filtered by empty release B: want satisfied, got %s", st)
	}
	if st := getFleetState(""); st != "partial" {
		t.Fatalf("unfiltered: want partial, got %s", st)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?releaseId=not-a-uuid", nil)
	if rr.Code != 400 {
		t.Fatalf("bad releaseId: code=%d", rr.Code)
	}
}

func TestDuePendingConfirmAndQueuedOrSuggested(t *testing.T) {
	srv := integrationServer(t)
	hostID := "conf-host-" + uuid.NewString()
	entryID := "conf-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "interactive")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	dueOnce := func() map[string]any {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
		if rr.Code != 200 {
			t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var due map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
			t.Fatal(err)
		}
		return due
	}

	entryIDs := func(key string) []string {
		t.Helper()
		due := dueOnce()
		raw, _ := due[key].([]any)
		out := []string{}
		for _, item := range raw {
			m, _ := item.(map[string]any)
			if id, ok := m["id"].(string); ok {
				out = append(out, id)
			}
		}
		return out
	}

	if ids := entryIDs("pendingConfirm"); len(ids) != 1 || ids[0] != entryID {
		t.Fatalf("pendingConfirm want [%s], got %v", entryID, ids)
	}
	if ids := entryIDs("queuedOrSuggested"); len(ids) != 0 {
		t.Fatalf("queuedOrSuggested want empty, got %v", ids)
	}

	// Confirm the pending job → step moves to queued.
	jobs, _ := dueOnce()["installJobs"].([]any)
	if len(jobs) == 0 {
		t.Fatalf("expected installJobs on due")
	}
	m, _ := jobs[0].(map[string]any)
	jobID, _ := m["jobId"].(string)
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/confirm", nil)
	if rr.Code != 200 {
		t.Fatalf("confirm: code=%d body=%s", rr.Code, rr.Body.String())
	}

	if ids := entryIDs("pendingConfirm"); len(ids) != 0 {
		t.Fatalf("pendingConfirm after confirm want empty, got %v", ids)
	}
	if ids := entryIDs("queuedOrSuggested"); len(ids) != 1 || ids[0] != entryID {
		t.Fatalf("queuedOrSuggested after confirm want [%s], got %v", entryID, ids)
	}

	// Regression: after confirm the fleet row must reflect the queued job,
	// not stay pending-confirm (planNeedsConfirm is recomputed from plan
	// steps and must not override actual job states).
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	if rr.Code != 200 {
		t.Fatalf("fleet after confirm: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID string `json:"hostId"`
			State  string `json:"state"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	for _, h := range snap.Hosts {
		if h.HostID == hostID && h.State != "queued" {
			t.Fatalf("fleet after confirm: want queued, got %s", h.State)
		}
	}
}

func TestFleetStatesPendingConfirmAndMissing(t *testing.T) {
	srv := integrationServer(t)
	hostID := "pc-host-" + uuid.NewString()
	entryID := "pc-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "interactive")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal) // plan needs confirm → §3.6 pending-confirm

	ghostHost := "ghost-host-" + uuid.NewString()
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`INSERT INTO rm.host (host_id, display_name) VALUES ($1, $2)`, ghostHost, ghostHost); err != nil {
		t.Fatalf("seed host without state: %v", err)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	if rr.Code != 200 {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID string `json:"hostId"`
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, h := range snap.Hosts {
		states[h.HostID] = h.State
	}
	if states[hostID] != "pending-confirm" {
		t.Fatalf("host %s: want pending-confirm, got %q", hostID, states[hostID])
	}
	if states[ghostHost] != "missing" {
		t.Fatalf("host %s: want missing, got %q", ghostHost, states[ghostHost])
	}
}

func TestFleetStaleClassification(t *testing.T) {
	srv := integrationServer(t)
	freshHost := "fresh-host-" + uuid.NewString()[:8]
	staleHost := "stale-host-" + uuid.NewString()[:8]
	putTestState(t, srv, freshHost, 1)
	putTestState(t, srv, staleHost, 1)

	// Age the stale host beyond the default 48h threshold via last_seen_at:
	// the reportedAt inside the state doc stays wrong-old too, mirroring a
	// silent Agent whose last report never advanced.
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`UPDATE rm.host SET last_seen_at = now() - interval '30 days' WHERE host_id=$1`, staleHost); err != nil {
		t.Fatalf("age host: %v", err)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	if rr.Code != 200 {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID          string `json:"hostId"`
			Stale           bool   `json:"stale"`
			StaleForSeconds int64  `json:"staleForSeconds"`
			LastSeenAt      string `json:"lastSeenAt"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	rows := map[string]struct {
		Stale         bool
		ForSeconds    int64
		LastSeenAtSet bool
	}{}
	for _, h := range snap.Hosts {
		rows[h.HostID] = struct {
			Stale         bool
			ForSeconds    int64
			LastSeenAtSet bool
		}{h.Stale, h.StaleForSeconds, h.LastSeenAt != ""}
	}
	fresh, ok := rows[freshHost]
	if !ok {
		t.Fatalf("fresh host missing from fleet: %v", rows)
	}
	if fresh.Stale || fresh.ForSeconds != 0 {
		t.Fatalf("fresh host flagged stale: %+v", fresh)
	}
	if !fresh.LastSeenAtSet {
		t.Fatalf("fresh host missing lastSeenAt")
	}
	old, ok := rows[staleHost]
	if !ok {
		t.Fatalf("stale host missing from fleet: %v", rows)
	}
	if !old.Stale || old.ForSeconds < int64(29*24*3600) {
		t.Fatalf("stale host not flagged: %+v", old)
	}
	if !old.LastSeenAtSet {
		t.Fatalf("stale host missing lastSeenAt")
	}
}

func TestFleetJobStuckClassification(t *testing.T) {
	srv := integrationServer(t)
	stuckHost := "stuck-host-" + uuid.NewString()[:8]
	freshHost := "run-host-" + uuid.NewString()[:8]
	entryID := "stuck-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, stuckHost, uniqueVal)
	putTestState(t, srv, freshHost, uniqueVal)

	// /due materializes one install job per host.
	for _, h := range []string{stuckHost, freshHost} {
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+h+"/due", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("due %s: code=%d body=%s", h, rr.Code, rr.Body.String())
		}
	}

	// Age the dispatched job on one host beyond the default 7d threshold.
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`UPDATE rm.install_job SET updated_at = now() - interval '30 days' WHERE host_id=$1`, stuckHost); err != nil {
		t.Fatalf("age job: %v", err)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID              string `json:"hostId"`
			JobStuck            bool   `json:"jobStuck"`
			OldestJobAgeSeconds int64  `json:"oldestJobAgeSeconds"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	rows := map[string]struct {
		Stuck bool
		Age   int64
	}{}
	for _, h := range snap.Hosts {
		rows[h.HostID] = struct {
			Stuck bool
			Age   int64
		}{h.JobStuck, h.OldestJobAgeSeconds}
	}
	stuck, ok := rows[stuckHost]
	if !ok {
		t.Fatalf("stuck host missing from fleet: %v", rows)
	}
	if !stuck.Stuck || stuck.Age < int64(29*24*3600) {
		t.Fatalf("job not flagged stuck: %+v", stuck)
	}
	fresh, ok := rows[freshHost]
	if !ok {
		t.Fatalf("fresh host missing from fleet: %v", rows)
	}
	if fresh.Stuck || fresh.Age < 0 {
		t.Fatalf("fresh job flagged stuck: %+v", fresh)
	}
}

func TestHostHistoryEndpoint(t *testing.T) {
	srv := integrationServer(t)
	hostID := "hist-host-" + uuid.NewString()[:8]
	entryID := "hist-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	// Materialize the install job via /due.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due struct {
		InstallJobs []struct {
			JobID string `json:"jobId"`
		} `json:"installJobs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}
	if len(due.InstallJobs) == 0 {
		t.Fatalf("no install job materialized: %s", rr.Body.String())
	}
	jobID := due.InstallJobs[0].JobID

	// Fail the job with an exit code (the "why" Diagnosis must show).
	tr := map[string]any{
		"toState":      "failed",
		"transitionId": uuid.NewString(),
		"exitCode":     51,
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", tr); rr.Code != http.StatusOK {
		t.Fatalf("job transition: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// A manual repair OpsJob completed with evidence.
	opsCreate := map[string]any{
		"hostId":      hostID,
		"requestedBy": "http-integration",
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops", opsCreate)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ops: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	opsID, _ := created["opsId"].(string)
	opsTr := map[string]any{"toState": "succeeded", "evidenceUri": "s3://relando-artifacts/it-evidence.log"}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops/"+opsID+"/transition", opsTr); rr.Code != http.StatusOK {
		t.Fatalf("ops transition: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// History must surface the terminal job (exit 51), the terminal ops job
	// with evidence, and the audit trail.
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/history", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("history: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var hist struct {
		HostID      string `json:"hostId"`
		InstallJobs []struct {
			JobID    string `json:"jobId"`
			State    string `json:"state"`
			ExitCode *int   `json:"exitCode"`
			EntryID  string `json:"entryId"`
		} `json:"installJobs"`
		OpsJobs []struct {
			OpsID       string `json:"opsId"`
			State       string `json:"state"`
			EvidenceURI string `json:"evidenceUri"`
		} `json:"opsJobs"`
		Events []struct {
			Action string `json:"action"`
			Actor  string `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	if hist.HostID != hostID {
		t.Fatalf("history hostId=%q want %q", hist.HostID, hostID)
	}
	foundJob := false
	for _, j := range hist.InstallJobs {
		if j.JobID == jobID {
			foundJob = true
			if j.State != "failed" || j.ExitCode == nil || *j.ExitCode != 51 || j.EntryID != entryID {
				t.Fatalf("terminal job shape: %+v", j)
			}
		}
	}
	if !foundJob {
		t.Fatalf("failed job not in history: %+v", hist.InstallJobs)
	}
	foundOps := false
	for _, o := range hist.OpsJobs {
		if o.OpsID == opsID {
			foundOps = true
			if o.State != "succeeded" || o.EvidenceURI == "" {
				t.Fatalf("terminal ops shape: %+v", o)
			}
		}
	}
	if !foundOps {
		t.Fatalf("ops job not in history: %+v", hist.OpsJobs)
	}
	actions := map[string]bool{}
	for _, e := range hist.Events {
		actions[e.Action] = true
	}
	for _, want := range []string{"job.transition", "ops.create", "ops.transition"} {
		if !actions[want] {
			t.Fatalf("audit action %q missing from events: %+v", want, hist.Events)
		}
	}
}

// P16: a host whose release entries match but whose requires fail (e.g. the
// Agent below the floor) never enters the campaign wave — it must still show
// up as ineligible with the reason instead of silently "satisfied".
func TestFleetRequiresBlockedSurfacesIneligible(t *testing.T) {
	srv := integrationServer(t)
	hostID := "blocked-host-" + uuid.NewString()[:8]
	entryID := "blocked-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal}}},
		"requiresDoc": map[string]any{"all": []any{map[string]any{"dim": "dbEngineVersion", "op": "gte", "value": "12.0"}}},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   "when_required",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body); rr.Code != http.StatusCreated {
		t.Fatalf("publish: code=%d body=%s", rr.Code, rr.Body.String())
	}
	releaseID := openTestRelease(t, srv, []string{entryID})

	// Matches `when` (sql.shared == uniqueVal) but misses the dbEngineVersion
	// dim, so `requires` is unknown and fails closed. `agent` is reported so
	// unrelated catalog entries do not add their own unknown-dimension reason.
	state := map[string]any{
		"reportedAt": "2026-09-21T00:00:00Z",
		"dimensions": map[string]any{"sql.shared": uniqueVal, "agent": "8.80"},
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state); rr.Code != http.StatusNoContent {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?releaseId="+releaseID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Hosts []struct {
			HostID string `json:"hostId"`
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range snap.Hosts {
		if h.HostID != hostID {
			continue
		}
		found = true
		if h.State != "ineligible" {
			t.Fatalf("blocked host: want ineligible, got %q (reason=%q)", h.State, h.Reason)
		}
		if !strings.Contains(h.Reason, "requires") || !strings.Contains(h.Reason, "dbEngineVersion") || !strings.Contains(h.Reason, entryID) {
			t.Fatalf("blocked host reason: want entry+requires reason, got %q", h.Reason)
		}
	}
	if !found {
		t.Fatalf("host %s missing from fleet", hostID)
	}
}

// Predicate grammar v2: a recursive `not(any(...))` publish round-trips through
// the contract, the due bundle exposes schemaVersion, and a missing dimension
// under `not` is unknown (ineligible) instead of silently eligible.
func TestPredicateV2NotPublishAndDue(t *testing.T) {
	srv := integrationServer(t)
	entryID := "v2-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	body := map[string]any{
		"entryId": entryID,
		"rev":     0,
		"family":  "sql",
		"whenDoc": map[string]any{"all": []any{
			map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal},
			map[string]any{"not": map[string]any{"any": []any{
				map[string]any{"dim": "windowsVersion", "op": "lt", "value": "10.0.19041"},
				map[string]any{"dim": "licenseModule", "op": "eq", "value": "legacy"},
			}}},
		}},
		"requiresDoc": map[string]any{},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish v2: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var published map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &published); err != nil {
		t.Fatal(err)
	}
	if got, _ := published["schemaVersion"].(float64); int(got) != 2 {
		t.Fatalf("published schemaVersion: got %v want 2", published["schemaVersion"])
	}
	openTestRelease(t, srv, []string{entryID})

	type dueEntry struct {
		ID            string `json:"id"`
		SchemaVersion int    `json:"schemaVersion"`
	}
	type dueIneligible struct {
		EntryID string `json:"entryId"`
		Reason  string `json:"reason"`
	}
	type dueBody struct {
		SchemaVersion int             `json:"schemaVersion"`
		Plan          []dueEntry      `json:"plan"`
		Ineligible    []dueIneligible `json:"ineligible"`
	}
	dueFor := func(hostID string, dims map[string]any) dueBody {
		t.Helper()
		state := map[string]any{
			"reportedAt": "2026-09-21T00:00:00Z",
			"dimensions": dims,
		}
		if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state); rr.Code != http.StatusNoContent {
			t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
		}
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var due dueBody
		if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
			t.Fatal(err)
		}
		return due
	}

	okHost := "v2-ok-" + uuid.NewString()[:8]
	okDue := dueFor(okHost, map[string]any{
		"sql.shared":     uniqueVal,
		"windowsVersion": "10.0.19045",
		"licenseModule":  "current",
	})
	if okDue.SchemaVersion != 2 {
		t.Fatalf("due schemaVersion: got %d want 2", okDue.SchemaVersion)
	}
	foundStep := false
	for _, step := range okDue.Plan {
		if step.ID == entryID {
			foundStep = true
			if step.SchemaVersion != 2 {
				t.Fatalf("plan step schemaVersion: got %d want 2", step.SchemaVersion)
			}
		}
	}
	if !foundStep {
		t.Fatalf("v2 entry missing from plan: %+v", okDue.Plan)
	}

	unknownHost := "v2-unknown-" + uuid.NewString()[:8]
	unknownDue := dueFor(unknownHost, map[string]any{
		"sql.shared":    uniqueVal,
		"licenseModule": "current",
	})
	for _, step := range unknownDue.Plan {
		if step.ID == entryID {
			t.Fatalf("missing dimension under not must not plan: %+v", unknownDue.Plan)
		}
	}
	foundReason := false
	for _, inel := range unknownDue.Ineligible {
		if inel.EntryID == entryID && strings.Contains(inel.Reason, "unknown dimension windowsVersion") {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("missing unknown-dimension reason: %+v", unknownDue.Ineligible)
	}
}

func TestPublishListCatalogCamelCase(t *testing.T) {
	srv := integrationServer(t)
	entryID := "http-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal}}},
		"requiresDoc": map[string]any{},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	raw, _ := json.Marshal(body)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/catalog/entries", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 201 {
		t.Fatalf("publish: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var published map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &published); err != nil {
		t.Fatal(err)
	}
	if published["entryId"] != entryID {
		t.Fatalf("publish response missing entryId camelCase: %v", published)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/rm/v1/catalog/entries?family=sql", nil)
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("list: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r["entryId"] == entryID {
			found = true
			if _, ok := r["whenDoc"]; !ok {
				t.Fatalf("list row missing whenDoc: %v", r)
			}
			if _, ok := r["EntryID"]; ok {
				t.Fatalf("list row has PascalCase EntryID: %v", r)
			}
			break
		}
	}
	if !found {
		t.Fatalf("entry %s not in list response", entryID)
	}
}

func TestTransitionJobHTTPIdempotent(t *testing.T) {
	srv := integrationServer(t)
	hostID := "http-host-" + uuid.NewString()
	jobID := uuid.New()
	transitionID := uuid.New()

	state := []byte(`{"reportedAt":"2026-09-21T00:00:00Z","dimensions":{"sql.shared":51}}`)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", bytes.NewReader(state))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 204 {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}

	payload, _ := json.Marshal(map[string]any{
		"toState":      "queued",
		"transitionId": transitionID,
	})
	path := "/api/rm/v1/hosts/" + hostID + "/jobs/" + jobID.String() + "/transitions"
	for i := 0; i < 2; i++ {
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+srv.Key)
		req.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != 200 {
			t.Fatalf("transition attempt %d: code=%d body=%s", i+1, rr.Code, rr.Body.String())
		}
	}
}

func TestOpsExecutorRefOnDue(t *testing.T) {
	srv := integrationServer(t)
	hostID := "ops-host-" + uuid.NewString()

	state := []byte(`{"reportedAt":"2026-09-21T00:00:00Z","dimensions":{"sql.shared":0}}`)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", bytes.NewReader(state))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 204 {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}

	create, _ := json.Marshal(map[string]any{
		"hostId":      hostID,
		"requestedBy": "integration",
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	})
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/rm/v1/ops", bytes.NewReader(create))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 201 {
		t.Fatalf("create ops: code=%d body=%s (apply migration 004_ops_executor.sql?)", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	opsID, _ := created["opsId"].(string)
	if opsID == "" {
		t.Fatalf("missing opsId: %v", created)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}
	opsJobs, _ := due["opsJobs"].([]any)
	if len(opsJobs) == 0 {
		t.Fatalf("expected opsJobs on due: %v", due)
	}
	found := false
	for _, raw := range opsJobs {
		m, _ := raw.(map[string]any)
		if m["opsId"] == opsID {
			found = true
			ref, _ := m["executorRef"].(map[string]any)
			if ref["id"] != "exec.statement_batch" {
				t.Fatalf("executorRef: %v", ref)
			}
			break
		}
	}
	if !found {
		t.Fatalf("ops %s not in due.opsJobs: %v", opsID, opsJobs)
	}

	tr, _ := json.Marshal(map[string]any{"toState": "succeeded"})
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/rm/v1/ops/"+opsID+"/transition", bytes.NewReader(tr))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestExtensionGalleryPinOnDue(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.example.gallery." + uuid.NewString()[:8]
	missingHash := "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

	// Publishing an executor/pack whose blob has not been uploaded must fail with 422.
	rrMissing := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": packID, "rev": 1, "contentHash": missingHash, "format": "manifest",
	})
	if rrMissing.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for missing blob, got %d: %s", rrMissing.Code, rrMissing.Body.String())
	}

	// Upload real manifest bytes first.
	manifestBytes := []byte(`{"id":"` + packID + `","rev":1,"steps":[{"op":"log","params":{"message":"ok"}}]}`)
	upReq := httptest.NewRequest(http.MethodPost, "/api/rm/v1/artifacts?kind=extension_pack", bytes.NewReader(manifestBytes))
	upReq.Header.Set("Authorization", "Bearer "+srv.Key)
	upReq.Header.Set("Content-Type", "application/json")
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusCreated {
		t.Fatalf("upload pack blob: code=%d body=%s", upRR.Code, upRR.Body.String())
	}
	var upResp struct {
		ContentHash string `json:"contentHash"`
		DownloadURI string `json:"downloadUri"`
	}
	if err := json.Unmarshal(upRR.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	hash := upResp.ContentHash

	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": packID, "rev": 1, "contentHash": hash, "format": "manifest",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish pack: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
		"pinnedRev": 1, "enabled": true, "updatedBy": "test",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("pin: code=%d body=%s", rr.Code, rr.Body.String())
	}
	t.Cleanup(func() {
		_ = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
			"pinnedRev": 1, "enabled": false, "updatedBy": "cleanup",
		})
	})

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/extensions", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list extensions: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var gallery []map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &gallery); err != nil {
		t.Fatal(err)
	}
	foundGallery := false
	for _, row := range gallery {
		if row["packId"] == packID {
			foundGallery = true
			if row["enabled"] != true {
				t.Fatalf("gallery enabled: %v", row)
			}
			for _, key := range []string{"latestProvides", "pinnedProvides"} {
				ids := testProvidesExecutorIDs(t, row[key])
				if len(ids) != 1 || ids[0] != packID {
					t.Fatalf("%s: %v, want synthesized executor %s", key, row[key], packID)
				}
			}
			break
		}
	}
	if !foundGallery {
		t.Fatalf("pack missing from gallery: %v", gallery)
	}

	hostID := "gallery-host-" + uuid.NewString()[:8]
	rr = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", map[string]any{"dimensions": map[string]any{}})
	if rr.Code != http.StatusNoContent && rr.Code != http.StatusOK {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}
	packs, _ := due["enabledPacks"].([]any)
	found := false
	for _, raw := range packs {
		m, _ := raw.(map[string]any)
		if m["id"] == packID {
			found = true
			if m["contentHash"] != hash {
				t.Fatalf("contentHash: %v", m)
			}
			ids := testProvidesExecutorIDs(t, m["provides"])
			if len(ids) != 1 || ids[0] != packID {
				t.Fatalf("legacy due provides: %v, want synthesized executor %s", m["provides"], packID)
			}
			break
		}
	}
	if !found {
		t.Fatalf("enabledPacks missing %s: %v", packID, packs)
	}
}

func TestArtifactDualModeStreamAndPresignRedirect(t *testing.T) {
	srv := integrationServer(t)
	payload := []byte("relando-dual-mode-artifact-" + uuid.NewString())
	upReq := httptest.NewRequest(http.MethodPost, "/api/rm/v1/artifacts?kind=delivery", bytes.NewReader(payload))
	upReq.Header.Set("Authorization", "Bearer "+srv.Key)
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusCreated {
		t.Fatalf("upload: code=%d body=%s", upRR.Code, upRR.Body.String())
	}
	var meta struct {
		ContentHash string `json:"contentHash"`
		DownloadURI string `json:"downloadUri"`
		Size        int64  `json:"size"`
	}
	if err := json.Unmarshal(upRR.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.DownloadURI == "" || meta.Size != int64(len(payload)) {
		t.Fatalf("unexpected upload response: %+v", meta)
	}

	// Priority 1: streaming download via Engine.
	streamRR := authedJSON(t, srv, http.MethodGet, meta.DownloadURI, nil)
	if streamRR.Code != http.StatusOK || !bytes.Equal(streamRR.Body.Bytes(), payload) {
		t.Fatalf("stream get: code=%d body=%q", streamRR.Code, streamRR.Body.String())
	}

	// Priority 2: presign=true issues 307 redirect to S3 presigned URL.
	redirRR := authedJSON(t, srv, http.MethodGet, meta.DownloadURI+"?presign=true", nil)
	if redirRR.Code != http.StatusTemporaryRedirect {
		t.Fatalf("presign redirect: want 307, got %d body=%s", redirRR.Code, redirRR.Body.String())
	}
	loc := redirRR.Header().Get("Location")
	if loc == "" || !strings.Contains(loc, "X-Amz-Signature") {
		t.Fatalf("missing SigV4 Location header: %q", loc)
	}
	s3Resp, err := http.Get(loc)
	if err != nil {
		t.Fatalf("fetch presigned S3 URL: %v", err)
	}
	defer s3Resp.Body.Close()
	if s3Resp.StatusCode != http.StatusOK {
		t.Fatalf("presigned S3 status=%d", s3Resp.StatusCode)
	}
}

func TestExecutorImmutabilityAndCatalogDisable(t *testing.T) {
	srv := integrationServer(t)
	upload := func(b []byte) string {
		req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/artifacts?kind=executor", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+srv.Key)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("upload: %d %s", rr.Code, rr.Body.String())
		}
		var out struct {
			ContentHash string `json:"contentHash"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out.ContentHash
	}
	h1 := upload([]byte(`{"steps":[{"op":"log","params":{"msg":"v1"}}]}`))
	h2 := upload([]byte(`{"steps":[{"op":"log","params":{"msg":"v2-tampered"}}]}`))
	execID := "exec.immutable." + uuid.NewString()[:8]

	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": execID, "rev": 1, "contentHash": h1, "format": "manifest",
	}); rr.Code != http.StatusCreated {
		t.Fatalf("first publish: %d %s", rr.Code, rr.Body.String())
	}
	// Idempotent re-publish with identical hash succeeds.
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": execID, "rev": 1, "contentHash": h1, "format": "manifest",
	}); rr.Code != http.StatusCreated {
		t.Fatalf("idempotent publish: %d %s", rr.Code, rr.Body.String())
	}
	// Mutating contentHash on existing (id, rev) must return 409 Conflict (P4).
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": execID, "rev": 1, "contentHash": h2, "format": "manifest",
	}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on executor hash mutation, got %d: %s", rr.Code, rr.Body.String())
	}

	entryID := "dis-entry-" + uuid.NewString()[:8]
	val := int(uuid.New().ID()%100000) + 1200000
	publishTestEntry(t, srv, entryID, val, "unattended")
	// Re-publishing same (entryId, rev) must return 409 Conflict.
	dupRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": val + 50}}},
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	})
	if dupRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate catalog (entryId, rev), got %d", dupRR.Code)
	}

	// Disable entry@0 and verify it disappears from active catalog but appears with includeDisabled=true.
	disRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries/"+entryID+"/revs/0/disable", nil)
	if disRR.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", disRR.Code, disRR.Body.String())
	}
	activeRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/entries", nil)
	if strings.Contains(activeRR.Body.String(), entryID) {
		t.Fatalf("disabled entry still in active list: %s", activeRR.Body.String())
	}
	incRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/entries?includeDisabled=true", nil)
	if !strings.Contains(incRR.Body.String(), entryID) {
		t.Fatalf("disabled entry missing from includeDisabled=true list")
	}
}

func TestWaveCapSatisfiedPreservationAndPolicyProgression(t *testing.T) {
	srv := integrationServer(t)
	entryID := "wave-entry-" + uuid.NewString()[:8]
	v0 := int(uuid.New().ID()%100000) + 1400000
	publishTestEntryOffer(t, srv, entryID, v0, "unattended", "when_required")

	satHost := "wave-sat-" + uuid.NewString()[:8]
	cand1 := "wave-c1-" + uuid.NewString()[:8]
	cand2 := "wave-c2-" + uuid.NewString()[:8]
	cand3 := "wave-c3-" + uuid.NewString()[:8]

	putTestState(t, srv, satHost, v0+1) // already at target state!
	putTestState(t, srv, cand1, v0)
	putTestState(t, srv, cand2, v0)
	putTestState(t, srv, cand3, v0)

	relBody := map[string]any{
		"label":        "wave-" + uuid.NewString()[:8],
		"policyDoc":    map[string]any{"canaryPercent": 100, "fleetCap": 1},
		"requirements": []map[string]any{{"catalogEntryId": entryID}},
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", relBody)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create release: %d %s", rr.Code, rr.Body.String())
	}
	var created map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	relID := created["releaseId"]
	t.Cleanup(func() {
		_ = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relID+"/close", nil)
	})

	fetchStates := func() map[string]string {
		fr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?releaseId="+relID, nil)
		if fr.Code != http.StatusOK {
			t.Fatalf("fleet: %d %s", fr.Code, fr.Body.String())
		}
		var snap struct {
			Hosts []struct {
				HostID string `json:"hostId"`
				State  string `json:"state"`
			} `json:"hosts"`
		}
		_ = json.Unmarshal(fr.Body.Bytes(), &snap)
		m := map[string]string{}
		for _, h := range snap.Hosts {
			m[h.HostID] = h.State
		}
		return m
	}

	st1 := fetchStates()
	// Already-satisfied host MUST stay satisfied even under fleetCap=1!
	if st1[satHost] != "satisfied" {
		t.Fatalf("satisfied host flipped under fleetCap=1: got %q", st1[satHost])
	}
	partialCount, inelCount := 0, 0
	for _, h := range []string{cand1, cand2, cand3} {
		switch st1[h] {
		case "partial":
			partialCount++
		case "ineligible":
			inelCount++
		default:
			t.Fatalf("unexpected candidate state %s=%q", h, st1[h])
		}
	}
	if partialCount != 1 || inelCount != 2 {
		t.Fatalf("want 1 partial + 2 ineligible under fleetCap=1, got partial=%d ineligible=%d", partialCount, inelCount)
	}

	// Step up rollout policy to fleetCap=3 via PATCH /releases/{id}/policy.
	patchRR := authedJSON(t, srv, http.MethodPatch, "/api/rm/v1/releases/"+relID+"/policy", map[string]any{
		"policyDoc": map[string]any{"canaryPercent": 100, "fleetCap": 3},
	})
	if patchRR.Code != http.StatusOK {
		t.Fatalf("patch policy: %d %s", patchRR.Code, patchRR.Body.String())
	}
	st2 := fetchStates()
	for _, h := range []string{cand1, cand2, cand3} {
		if st2[h] != "partial" {
			t.Fatalf("after stepping fleetCap=3, want %s=partial, got %q", h, st2[h])
		}
	}
}

func TestStrictP14PlanConfirmAndPreview(t *testing.T) {
	srv := integrationServer(t)
	v0 := int(uuid.New().ID()%100000) + 1600000
	step1 := "p14-unatt-" + uuid.NewString()[:8]
	step2 := "p14-uac-" + uuid.NewString()[:8]
	hostID := "p14-host-" + uuid.NewString()[:8]

	publishTestEntryOffer(t, srv, step1, v0, "unattended", "when_required")
	publishTestEntryOffer(t, srv, step2, v0+1, "unattended_after_confirm", "when_required")
	putTestState(t, srv, hostID, v0)

	// Dry-run release preview before opening.
	prevRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/preview", map[string]any{
		"label":        "preview-p14",
		"policyDoc":    map[string]any{"canaryPercent": 100},
		"requirements": []map[string]any{{"catalogEntryId": step1}, {"catalogEntryId": step2}},
	})
	if prevRR.Code != http.StatusOK {
		t.Fatalf("preview release: %d %s", prevRR.Code, prevRR.Body.String())
	}
	var prev map[string]any
	_ = json.Unmarshal(prevRR.Body.Bytes(), &prev)
	if prev["needsConfirm"].(float64) < 1 {
		t.Fatalf("expected preview needsConfirm >= 1, got %v", prev)
	}

	relID := openTestRelease(t, srv, []string{step1, step2})
	t.Cleanup(func() {
		_ = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relID+"/close", nil)
	})

	dueRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if dueRR.Code != http.StatusOK {
		t.Fatalf("due: %d %s", dueRR.Code, dueRR.Body.String())
	}
	var due struct {
		PlanNeedsConfirm    bool     `json:"planNeedsConfirm"`
		PlanDigest          string   `json:"planDigest"`
		ConfirmedPlanDigest *string  `json:"confirmedPlanDigest"`
		CampaignEntryIDs    []string `json:"campaignEntryIds"`
		PendingConfirm      []any    `json:"pendingConfirm"`
	}
	_ = json.Unmarshal(dueRR.Body.Bytes(), &due)
	if !due.PlanNeedsConfirm || due.PlanDigest == "" || due.ConfirmedPlanDigest != nil {
		t.Fatalf("strict P14 due mismatch: %+v", due)
	}
	// Under strict P14, BOTH steps (even step1 which is unattended) are held in pendingConfirm!
	if len(due.PendingConfirm) != 2 {
		t.Fatalf("strict P14: expected both steps in pendingConfirm, got %d", len(due.PendingConfirm))
	}

	// Confirm the host plan by planDigest -> both jobs move to queued and confirmedPlanDigest matches!
	confRR := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/plan/confirm", map[string]any{
		"planDigest": due.PlanDigest,
	})
	if confRR.Code != http.StatusOK {
		t.Fatalf("confirm plan: %d %s", confRR.Code, confRR.Body.String())
	}
	dueAfterRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	var dueAfter struct {
		PlanDigest          string  `json:"planDigest"`
		ConfirmedPlanDigest *string `json:"confirmedPlanDigest"`
		PendingConfirm      []any   `json:"pendingConfirm"`
		QueuedOrSuggested   []any   `json:"queuedOrSuggested"`
	}
	_ = json.Unmarshal(dueAfterRR.Body.Bytes(), &dueAfter)
	if dueAfter.ConfirmedPlanDigest == nil || *dueAfter.ConfirmedPlanDigest != due.PlanDigest {
		t.Fatalf("expected confirmedPlanDigest=%s, got %v", due.PlanDigest, dueAfter.ConfirmedPlanDigest)
	}
	if len(dueAfter.PendingConfirm) != 0 || len(dueAfter.QueuedOrSuggested) != 2 {
		t.Fatalf("after confirm: pending=%d queued=%d", len(dueAfter.PendingConfirm), len(dueAfter.QueuedOrSuggested))
	}
}

func testMinimalWasm() []byte {
	return append([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}, make([]byte, 8)...)
}

func testZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write(entries[name]); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func testPackBundle(t *testing.T, manifest map[string]any, modules map[string][]byte) []byte {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal pack manifest: %v", err)
	}
	entries := map[string][]byte{"relando.pack.json": raw}
	for name, data := range modules {
		entries[name] = data
	}
	return testZip(t, entries)
}

func testPackManifest(packID string, rev int, caps []string, engineID string, engineCaps []string) map[string]any {
	executor := map[string]any{"id": engineID, "module": "engines/engine.wasm"}
	if engineCaps != nil {
		executor["capabilities"] = engineCaps
	}
	return map[string]any{
		"apiVersion":   "relando.ext/v1",
		"id":           packID,
		"rev":          rev,
		"capabilities": caps,
		"executors":    []any{executor},
	}
}

func uploadTestArtifact(t *testing.T, srv *Server, payload []byte, kind string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/artifacts?kind="+url.QueryEscape(kind), bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("upload artifact: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		ContentHash string `json:"contentHash"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ContentHash == "" {
		t.Fatalf("upload artifact missing contentHash: %s", rr.Body.String())
	}
	return out.ContentHash
}

func publishTestPackBundle(t *testing.T, srv *Server, packID string, rev int, manifest map[string]any) string {
	t.Helper()
	bundle := testPackBundle(t, manifest, map[string][]byte{"engines/engine.wasm": testMinimalWasm()})
	hash := uploadTestArtifact(t, srv, bundle, "extension_pack")
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": packID, "rev": rev, "contentHash": hash, "format": "archive",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish archive pack %s@%d: code=%d body=%s", packID, rev, rr.Code, rr.Body.String())
	}
	return hash
}

func testProvidesExecutorIDs(t *testing.T, raw any) []string {
	t.Helper()
	provides, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("provides is not an object: %v", raw)
	}
	executors, ok := provides["executors"].([]any)
	if !ok {
		t.Fatalf("provides.executors is not an array: %v", provides)
	}
	ids := make([]string, 0, len(executors))
	for _, rawExec := range executors {
		exec, _ := rawExec.(map[string]any)
		id, _ := exec["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func TestPackBundlePublishRejectsInvalid(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.http.invalid." + uuid.NewString()[:8]

	publish := func(id string, rev int, hash string) *httptest.ResponseRecorder {
		return authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
			"id": id, "rev": rev, "contentHash": hash, "format": "archive",
		})
	}
	assertNoExecutor := func(id string, rev int) {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodGet, fmt.Sprintf("/api/rm/v1/executors/%s/revs/%d", id, rev), nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("executor %s@%d must not exist after invalid publish: code=%d body=%s", id, rev, rr.Code, rr.Body.String())
		}
	}

	notZip := uploadTestArtifact(t, srv, []byte("not-a-pack-bundle"), "extension_pack")
	rr := publish(packID, 1, notZip)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "invalid pack bundle") {
		t.Fatalf("non-zip archive: code=%d body=%s, want 422 invalid pack bundle", rr.Code, rr.Body.String())
	}
	assertNoExecutor(packID, 1)

	missingManifest := uploadTestArtifact(t, srv, testZip(t, map[string][]byte{"README.md": []byte("inert")}), "extension_pack")
	rr = publish(packID, 1, missingManifest)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "relando.pack.json") {
		t.Fatalf("zip without manifest: code=%d body=%s", rr.Code, rr.Body.String())
	}
	assertNoExecutor(packID, 1)

	otherID := "ext.http.other." + uuid.NewString()[:8]
	idMismatch := testPackBundle(t, testPackManifest(otherID, 1, []string{"fs_read"}, otherID+":engine", []string{"fs_read"}), map[string][]byte{"engines/engine.wasm": testMinimalWasm()})
	hash := uploadTestArtifact(t, srv, idMismatch, "extension_pack")
	rr = publish(packID, 1, hash)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "does not match registry id") {
		t.Fatalf("id mismatch: code=%d body=%s", rr.Code, rr.Body.String())
	}
	assertNoExecutor(packID, 1)

	revMismatch := testPackBundle(t, testPackManifest(packID, 2, []string{"fs_read"}, packID+":engine", []string{"fs_read"}), map[string][]byte{"engines/engine.wasm": testMinimalWasm()})
	hash = uploadTestArtifact(t, srv, revMismatch, "extension_pack")
	rr = publish(packID, 1, hash)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "does not match registry rev") {
		t.Fatalf("rev mismatch: code=%d body=%s", rr.Code, rr.Body.String())
	}
	assertNoExecutor(packID, 1)

	execID := "exec.http.archive." + uuid.NewString()[:8]
	execHash := uploadTestArtifact(t, srv, testPackBundle(t, testPackManifest(packID, 1, []string{"fs_read"}, packID+":engine", []string{"fs_read"}), map[string][]byte{"engines/engine.wasm": testMinimalWasm()}), "executor")
	rr = publish(execID, 1, execHash)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "exec.* archives are rejected") {
		t.Fatalf("exec archive: code=%d body=%s", rr.Code, rr.Body.String())
	}
	assertNoExecutor(execID, 1)
}

func TestPackBundlePinnedProvidesOnDueAndGallery(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.http.pinned." + uuid.NewString()[:8]
	engine1 := packID + ":engine"
	engine2 := packID + ":engine2"
	hash1 := publishTestPackBundle(t, srv, packID, 1, testPackManifest(packID, 1, []string{"fs_read"}, engine1, []string{"fs_read"}))
	hash2 := publishTestPackBundle(t, srv, packID, 2, testPackManifest(packID, 2, []string{"fs_read", "store_exec"}, engine2, []string{"store_exec"}))

	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
		"pinnedRev": 1, "enabled": true, "updatedBy": "test",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("pin: code=%d body=%s", rr.Code, rr.Body.String())
	}
	t.Cleanup(func() {
		_ = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
			"pinnedRev": 1, "enabled": false, "updatedBy": "cleanup",
		})
	})

	hostID := "pinned-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 0)
	dueRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if dueRR.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", dueRR.Code, dueRR.Body.String())
	}
	var due map[string]any
	if err := json.Unmarshal(dueRR.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}
	packs, _ := due["enabledPacks"].([]any)
	foundDue := false
	for _, raw := range packs {
		m, _ := raw.(map[string]any)
		if m["id"] != packID {
			continue
		}
		foundDue = true
		if m["rev"] != float64(1) || m["contentHash"] != hash1 {
			t.Fatalf("due pinned rev: %v, want rev 1 hash %s", m, hash1)
		}
		ids := testProvidesExecutorIDs(t, m["provides"])
		if len(ids) != 1 || ids[0] != engine1 {
			t.Fatalf("due provides = %v, want pinned engine %s (not %s)", m["provides"], engine1, engine2)
		}
	}
	if !foundDue {
		t.Fatalf("enabledPacks missing %s: %v", packID, packs)
	}

	galleryRR := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/extensions", nil)
	if galleryRR.Code != http.StatusOK {
		t.Fatalf("gallery: code=%d body=%s", galleryRR.Code, galleryRR.Body.String())
	}
	var gallery []map[string]any
	if err := json.Unmarshal(galleryRR.Body.Bytes(), &gallery); err != nil {
		t.Fatal(err)
	}
	foundGallery := false
	for _, row := range gallery {
		if row["packId"] != packID {
			continue
		}
		foundGallery = true
		if row["latestRev"] != float64(2) || row["contentHash"] != hash2 {
			t.Fatalf("gallery latest: %v, want rev 2 hash %s", row, hash2)
		}
		if row["pinnedRev"] != float64(1) || row["pinnedContentHash"] != hash1 {
			t.Fatalf("gallery pinned: %v, want rev 1 hash %s", row, hash1)
		}
		latestIDs := testProvidesExecutorIDs(t, row["latestProvides"])
		if len(latestIDs) != 1 || latestIDs[0] != engine2 {
			t.Fatalf("latestProvides = %v, want %s", row["latestProvides"], engine2)
		}
		pinnedIDs := testProvidesExecutorIDs(t, row["pinnedProvides"])
		if len(pinnedIDs) != 1 || pinnedIDs[0] != engine1 {
			t.Fatalf("pinnedProvides = %v, want %s", row["pinnedProvides"], engine1)
		}
		caps, _ := row["capabilities"].([]any)
		got := make([]string, 0, len(caps))
		for _, cap := range caps {
			got = append(got, fmt.Sprint(cap))
		}
		if strings.Join(got, ",") != "fs_read,store_exec" {
			t.Fatalf("gallery capabilities = %v, want fs_read,store_exec", caps)
		}
	}
	if !foundGallery {
		t.Fatalf("gallery missing %s: %v", packID, gallery)
	}
}

func TestExtExecutorRefValidationOnCatalogAndOps(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.http.refs." + uuid.NewString()[:8]
	engineID := packID + ":engine"
	publishTestPackBundle(t, srv, packID, 1, testPackManifest(packID, 1, []string{"fs_read"}, engineID, []string{"fs_read"}))

	legacyID := "ext.http.refs.legacy." + uuid.NewString()[:8]
	legacyHash := uploadTestArtifact(t, srv, []byte(`{"id":"`+legacyID+`","rev":1,"steps":[]}`), "extension_pack")
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": legacyID, "rev": 1, "contentHash": legacyHash, "format": "manifest",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish legacy pack: code=%d body=%s", rr.Code, rr.Body.String())
	}

	hostID := "ext-ref-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 0)

	catalogBody := func(entryID string, value int, refID string, refRev int) map[string]any {
		return map[string]any{
			"entryId":     entryID,
			"rev":         0,
			"family":      "sql",
			"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": value}}},
			"requiresDoc": map[string]any{},
			"advancesDoc": map[string]any{"sql.shared": value + 1},
			"offerMode":   "always",
			"startMode":   "unattended",
			"priority":    10,
			"executorRef": map[string]any{"id": refID, "rev": refRev},
			"publishedBy": "http-integration",
		}
	}
	catalog := func(entryID string, value int, refID string, refRev int) *httptest.ResponseRecorder {
		return authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", catalogBody(entryID, value, refID, refRev))
	}
	ops := func(refID string, refRev int) *httptest.ResponseRecorder {
		return authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops", map[string]any{
			"hostId":      hostID,
			"requestedBy": "http-integration",
			"executorRef": map[string]any{"id": refID, "rev": refRev},
		})
	}

	baseVal := int(uuid.New().ID()%100000) + 500000
	if rr := catalog("ref-bare-"+uuid.NewString()[:8], baseVal, packID, 1); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "bundle requires engine id") {
		t.Fatalf("catalog bare archive ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := catalog("ref-engine-"+uuid.NewString()[:8], baseVal+1, engineID, 1); rr.Code != http.StatusCreated {
		t.Fatalf("catalog declared engine ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := catalog("ref-unknown-"+uuid.NewString()[:8], baseVal+2, packID+":missing", 1); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "does not declare that engine") {
		t.Fatalf("catalog unknown engine ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := catalog("ref-legacy-"+uuid.NewString()[:8], baseVal+3, legacyID, 1); rr.Code != http.StatusCreated {
		t.Fatalf("catalog legacy bare ref: code=%d body=%s", rr.Code, rr.Body.String())
	}

	if rr := ops(packID, 1); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "bundle requires engine id") {
		t.Fatalf("ops bare archive ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := ops(engineID, 1); rr.Code != http.StatusCreated {
		t.Fatalf("ops declared engine ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := ops(packID+":missing", 1); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "does not declare that engine") {
		t.Fatalf("ops unknown engine ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := ops(legacyID, 1); rr.Code != http.StatusCreated {
		t.Fatalf("ops legacy bare ref: code=%d body=%s", rr.Code, rr.Body.String())
	}
}
