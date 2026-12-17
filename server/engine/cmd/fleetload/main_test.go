package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func metricsServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer dev-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
}

func TestRequireEngineMetrics(t *testing.T) {
	full := strings.Join([]string{
		"relando_engine_go_goroutines 42",
		"relando_engine_go_heap_alloc_bytes 1048576",
		"relando_engine_go_heap_sys_bytes 2097152",
		"relando_engine_go_sys_bytes 3145728",
		"relando_engine_go_gc_cycles_total 7",
	}, "\n")
	srv := metricsServer(t, full)
	defer srv.Close()
	if err := requireEngineMetrics(context.Background(), newAPIClient(srv.URL, "dev-key")); err != nil {
		t.Fatalf("requireEngineMetrics: %v", err)
	}

	partial := metricsServer(t, "relando_engine_due_requests_total 3\n")
	defer partial.Close()
	err := requireEngineMetrics(context.Background(), newAPIClient(partial.URL, "dev-key"))
	if err == nil {
		t.Fatalf("missing observability series must fail closed")
	}
	for _, want := range []string{"relando_engine_go_goroutines", "relando_engine_go_gc_cycles_total"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %s", err, want)
		}
	}
}

func TestRequireFleetCounterProgress(t *testing.T) {
	ok := &phaseReport{
		Due:     &loadStats{Count: 20},
		Metrics: metricsDelta{DueRequests: 20, FleetEvals: 20, FleetEvalHosts: 8000},
	}
	if err := requireFleetCounterProgress(ok); err != nil {
		t.Fatalf("requireFleetCounterProgress: %v", err)
	}
	for name, warm := range map[string]*phaseReport{
		"no due":          {Metrics: metricsDelta{FleetEvals: 1, FleetEvalHosts: 1}},
		"no due counter":  {Due: &loadStats{Count: 2}, Metrics: metricsDelta{FleetEvals: 2, FleetEvalHosts: 2}},
		"no fleet evals":  {Due: &loadStats{Count: 2}, Metrics: metricsDelta{DueRequests: 2, FleetEvalHosts: 2}},
		"no scanned rows": {Due: &loadStats{Count: 2}, Metrics: metricsDelta{DueRequests: 2, FleetEvals: 2}},
	} {
		if err := requireFleetCounterProgress(warm); err == nil {
			t.Fatalf("%s must fail closed", name)
		}
	}
}

// fixtureDueBody renders the /due body each fixture tier must produce.
func fixtureDueBody(tier int) string {
	switch tier {
	case hostTierDue:
		return `{"plan":[{"id":"lt.app.line"}],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v",` +
			`"collection":{"state":"ready","requirements":[]},"probePlan":null}`
	case hostTierAligned:
		return `{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v",` +
			`"collection":{"state":"ready","requirements":[]},"probePlan":null}`
	default:
		return `{"plan":[],"ineligible":[{"entryId":"lt.agent.floor","reason":"requires not satisfied"}],` +
			`"supplyLockDigest":null,"vocabularyVersion":"v",` +
			`"collection":{"state":"ready","requirements":[]},"probePlan":null}`
	}
}

func fixtureTierServer(t *testing.T, hosts []fixtureHost) *httptest.Server {
	t.Helper()
	tiers := make(map[string]int, len(hosts))
	for _, host := range hosts {
		tiers[host.HostID] = host.Tier
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dev-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/parameters") {
			_, _ = io.WriteString(w, `{"hostId":"x","parameters":[]}`)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/due") {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/rm/v1/hosts/"), "/due")
		tier, ok := tiers[id]
		if !ok {
			http.Error(w, "unknown host", http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, fixtureDueBody(tier))
	}))
}

// TestRunWarmupWarmsEveryHost covers full-coverage warm-up: one /due per
// fixture host, one /parameters per Diagnosis host, and per-tier validation.
func TestRunWarmupWarmsEveryHost(t *testing.T) {
	set, err := buildFixtureSet("lt", 100, 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildFixtureSet: %v", err)
	}
	srv := fixtureTierServer(t, set.Hosts)
	defer srv.Close()

	dueRec, paramsRec, warmed, _, err := runWarmup(context.Background(), newAPIClient(srv.URL, "dev-key"), "lt", 1, set.Hosts, 0)
	if err != nil {
		t.Fatalf("runWarmup: %v", err)
	}
	if warmed != len(set.Hosts) {
		t.Fatalf("warmed = %d, want %d", warmed, len(set.Hosts))
	}
	if dueRec.total() != len(set.Hosts) {
		t.Fatalf("warm-up /due requests = %d, want %d", dueRec.total(), len(set.Hosts))
	}
	if paramsRec.total() != 5 {
		t.Fatalf("warm-up /parameters requests = %d, want 5", paramsRec.total())
	}
}

// TestRunWarmupFailsOnInvariantViolation proves the per-tier assertions fail
// closed instead of silently measuring a broken fixture.
func TestRunWarmupFailsOnInvariantViolation(t *testing.T) {
	set, err := buildFixtureSet("lt", 100, 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildFixtureSet: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/parameters") {
			_, _ = io.WriteString(w, `{"hostId":"x","parameters":[]}`)
			return
		}
		// Every host reports an empty plan: the due tier must fail.
		_, _ = io.WriteString(w, `{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v",`+
			`"collection":{"state":"ready","requirements":[]},"probePlan":null}`)
	}))
	defer srv.Close()
	_, _, _, _, err = runWarmup(context.Background(), newAPIClient(srv.URL, "dev-key"), "lt", 1, set.Hosts, 0)
	if err == nil || !strings.Contains(err.Error(), "due-tier host returned an empty plan") {
		t.Fatalf("empty-plan fixture must fail warm-up, got %v", err)
	}
}

func TestCheckWarmupCoverage(t *testing.T) {
	if err := checkWarmupCoverage(800, 800); err != nil {
		t.Fatalf("full coverage: %v", err)
	}
	if err := checkWarmupCoverage(640, 800); err != nil {
		t.Fatalf("exactly 80%% coverage must pass: %v", err)
	}
	if err := checkWarmupCoverage(639, 800); err == nil {
		t.Fatalf("79.9%% coverage must fail")
	}
	if err := checkWarmupCoverage(0, 0); err == nil {
		t.Fatalf("zero hosts must fail")
	}
}

func TestDirtyControlPlane(t *testing.T) {
	if got := dirtyControlPlane(controlPlaneCounts{TotalHosts: 800}); got != "" {
		t.Fatalf("clean control plane = %q", got)
	}
	got := dirtyControlPlane(controlPlaneCounts{
		TotalHosts: 803, ForeignHosts: 3,
		CatalogEntries: 7, ForeignEntries: 1,
		OpenReleases: 2, ForeignReleases: 1,
	})
	for _, want := range []string{"3 non-prefixed hosts", "1 non-fixture open releases", "1 non-fixture active catalog entries"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dirty text %q does not name %q", got, want)
		}
	}
}

// TestRecorderConcurrent exercises the shared recorder under the same
// concurrent access pattern the load phases use.
func TestRecorderConcurrent(t *testing.T) {
	rec := newRecorder()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec.ok(time.Duration(i) * time.Millisecond)
			if i%10 == 0 {
				rec.fail(time.Millisecond, "probe failed")
			}
		}(i)
	}
	wg.Wait()
	if rec.total() != 55 {
		t.Fatalf("total = %d, want 55", rec.total())
	}
	latencies, errs, samples, _ := rec.snapshot()
	if len(latencies) != 50 || errs != 5 || len(samples) != 5 {
		t.Fatalf("snapshot = %d latencies, %d errors, %d samples", len(latencies), errs, len(samples))
	}
}

func TestSettleFleetCacheWaitsForRebuild(t *testing.T) {
	var dueHits, recomputes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/rm/v1/hosts/lt-0001/due":
			dueHits.Add(1)
			recomputes.Add(1)
			_, _ = io.WriteString(w, `{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v1"}`)
		case "/metrics":
			_, _ = fmt.Fprintf(w, "relando_engine_fleet_cache_recomputes_total %d\n", recomputes.Load())
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if err := settleFleetCache(context.Background(), newAPIClient(srv.URL, "dev-key"), []string{"lt-0001"}); err != nil {
		t.Fatalf("settleFleetCache: %v", err)
	}
	if dueHits.Load() != 1 {
		t.Fatalf("due triggers = %d, want 1", dueHits.Load())
	}
}

func TestSettleFleetCacheWithoutCacheSeries(t *testing.T) {
	var dueHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/rm/v1/hosts/lt-0001/due":
			dueHits.Add(1)
			_, _ = io.WriteString(w, `{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v1"}`)
		case "/metrics":
			_, _ = io.WriteString(w, "relando_engine_go_goroutines 1\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if err := settleFleetCache(context.Background(), newAPIClient(srv.URL, "dev-key"), []string{"lt-0001"}); err != nil {
		t.Fatalf("settleFleetCache: %v", err)
	}
	if dueHits.Load() != 1 {
		t.Fatalf("due triggers = %d, want 1", dueHits.Load())
	}
}
