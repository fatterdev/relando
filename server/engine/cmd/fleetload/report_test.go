package main

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	samples := make([]time.Duration, 0, 100)
	for i := 1; i <= 100; i++ {
		samples = append(samples, time.Duration(i)*time.Millisecond)
	}
	cases := []struct {
		p    float64
		want time.Duration
	}{
		{0, 1 * time.Millisecond},
		{50, 50 * time.Millisecond},
		{95, 95 * time.Millisecond},
		{99, 99 * time.Millisecond},
		{100, 100 * time.Millisecond},
	}
	for _, tc := range cases {
		if got := percentile(samples, tc.p); got != tc.want {
			t.Fatalf("percentile(%v) = %v, want %v", tc.p, got, tc.want)
		}
	}
	if got := percentile(nil, 95); got != 0 {
		t.Fatalf("percentile(nil) = %v, want 0", got)
	}
	if got := percentile([]time.Duration{7 * time.Millisecond}, 99); got != 7*time.Millisecond {
		t.Fatalf("single-sample percentile = %v", got)
	}
}

func TestPerRequest(t *testing.T) {
	if got := perRequest(1000, 100); got != 10 {
		t.Fatalf("perRequest = %v, want 10", got)
	}
	if got := perRequest(1000, 0); got != 0 {
		t.Fatalf("perRequest with zero denominator = %v, want 0", got)
	}
	if got := perRequest(0, 5); got != 0 {
		t.Fatalf("perRequest zero total = %v, want 0", got)
	}
}

func TestParsePrometheusText(t *testing.T) {
	text := strings.Join([]string{
		"# HELP relando_engine_due_requests_total counter",
		"relando_engine_due_requests_total 12",
		"relando_engine_go_heap_alloc_bytes 1048576",
		`relando_engine_http_requests_total{method="GET",status="200"} 9`,
		"",
	}, "\n")
	metrics, err := parsePrometheusText(text)
	if err != nil {
		t.Fatalf("parsePrometheusText: %v", err)
	}
	if metrics["relando_engine_due_requests_total"] != 12 {
		t.Fatalf("due counter = %d", metrics["relando_engine_due_requests_total"])
	}
	if metrics["relando_engine_go_heap_alloc_bytes"] != 1<<20 {
		t.Fatalf("heap gauge = %d", metrics["relando_engine_go_heap_alloc_bytes"])
	}
	if _, ok := metrics[`relando_engine_http_requests_total{method="GET",status="200"}`]; ok {
		t.Fatalf("labeled series must be skipped")
	}
	if _, err := parsePrometheusText("broken line"); err == nil {
		t.Fatalf("malformed line must fail")
	}
}

func TestBuildPhaseReportRatios(t *testing.T) {
	rec := newRecorder()
	rec.ok(10 * time.Millisecond)
	rec.ok(20 * time.Millisecond)
	before := phaseSample{
		Metrics: map[string]int64{
			"relando_engine_due_requests_total":     10,
			"relando_engine_fleet_evals_total":      10,
			"relando_engine_fleet_eval_hosts_total": 1000,
			"relando_engine_go_heap_alloc_bytes":    1 << 20,
			"relando_engine_go_goroutines":          50,
			"relando_engine_go_gc_cycles_total":     5,
		},
	}
	after := phaseSample{
		Metrics: map[string]int64{
			"relando_engine_due_requests_total":     110,
			"relando_engine_fleet_evals_total":      115,
			"relando_engine_fleet_eval_hosts_total": 110000,
			"relando_engine_go_heap_alloc_bytes":    2 << 20,
			"relando_engine_go_goroutines":          55,
			"relando_engine_go_gc_cycles_total":     15,
		},
		DB: dbCounters{XactCommit: 500, TupReturned: 100000, TupFetched: 5000},
	}
	pr := buildPhaseReport(before, after, rec, nil, nil, time.Second, nil)
	if pr.Metrics.DueRequests != 100 {
		t.Fatalf("due delta = %d, want 100", pr.Metrics.DueRequests)
	}
	if pr.Metrics.FleetEvals != 105 || pr.Metrics.FleetEvalHosts != 109000 {
		t.Fatalf("fleet deltas = %d/%d, want 105/109000", pr.Metrics.FleetEvals, pr.Metrics.FleetEvalHosts)
	}
	if pr.Metrics.FleetEvalsPerDue != 1.05 {
		t.Fatalf("fleet evals per due = %v, want 1.05", pr.Metrics.FleetEvalsPerDue)
	}
	if pr.Metrics.ParamsRequests != 0 || pr.Metrics.FleetEvalsPerParams != 0 {
		t.Fatalf("params attribution without /parameters = %+v", pr.Metrics)
	}
	if pr.Metrics.FleetEvalAttribution != "n/a" {
		t.Fatalf("attribution = %q, want n/a", pr.Metrics.FleetEvalAttribution)
	}
	if pr.Metrics.HostsScannedPerDue != 1090 {
		t.Fatalf("hosts scanned per due = %v, want 1090", pr.Metrics.HostsScannedPerDue)
	}
	if want := 109000.0 / 105.0; math.Abs(pr.Metrics.HostsScannedPerFleetEval-want) > 1e-9 {
		t.Fatalf("hosts scanned per fleet eval = %v, want %v", pr.Metrics.HostsScannedPerFleetEval, want)
	}
	if pr.Metrics.GCCycles != 10 {
		t.Fatalf("gc cycles delta = %d, want 10", pr.Metrics.GCCycles)
	}
	if pr.DB.RowsPerDue != 1000 || pr.DB.FetchedPerDue != 50 || pr.DB.XactsPerDue != 5 {
		t.Fatalf("db ratios = %+v", pr.DB)
	}
	if pr.Resources.HeapAllocPeak != 2<<20 || pr.Resources.HeapAllocRetained != 1<<20 {
		t.Fatalf("heap peak/retained = %d/%d, want 2 MiB/1 MiB", pr.Resources.HeapAllocPeak, pr.Resources.HeapAllocRetained)
	}
	if pr.Resources.GoroutinesDeltaPct != 10 {
		t.Fatalf("goroutine delta = %v%%, want 10%%", pr.Resources.GoroutinesDeltaPct)
	}
	if pr.Resources.GoroutinesMax != 55 {
		t.Fatalf("goroutines max = %d, want 55", pr.Resources.GoroutinesMax)
	}
	if pr.Due == nil || pr.Due.Count != 2 || pr.Due.P50Ms != 10 {
		t.Fatalf("due stats = %+v", pr.Due)
	}
	if pr.Invalid {
		t.Fatalf("forward deltas must not mark the phase invalid: %s", pr.InvalidNote)
	}

	// A steady phase with /parameters traffic attributes one fleet evaluation
	// per successful /parameters request before dividing by /due.
	paramsRec := newRecorder()
	for i := 0; i < 5; i++ {
		paramsRec.ok(5 * time.Millisecond)
	}
	steady := buildPhaseReport(before, after, rec, paramsRec, nil, time.Second, nil)
	if steady.Metrics.ParamsRequests != 5 {
		t.Fatalf("params requests = %d, want 5", steady.Metrics.ParamsRequests)
	}
	if steady.Metrics.FleetEvalsPerDue != 1.0 {
		t.Fatalf("steady fleet evals per due = %v, want 1.00", steady.Metrics.FleetEvalsPerDue)
	}
	if steady.Metrics.FleetEvalsPerParams != 1.0 {
		t.Fatalf("steady fleet evals per params = %v, want 1.00", steady.Metrics.FleetEvalsPerParams)
	}
	if steady.Metrics.FleetEvalAttribution != "ok" {
		t.Fatalf("steady attribution = %q, want ok", steady.Metrics.FleetEvalAttribution)
	}
	// /parameters scans the fleet too: its 5x1038 hosts are netted out of the
	// /due ratio, so the value stays ~800 rather than inflating.
	wantNet := (109000.0 - 5*(109000.0/105.0)) / 100.0
	if math.Abs(steady.Metrics.HostsScannedPerDue-wantNet) > 1e-9 {
		t.Fatalf("steady hosts scanned per due = %v, want %v", steady.Metrics.HostsScannedPerDue, wantNet)
	}
	if steady.Metrics.FleetEvalHosts != 109000 {
		t.Fatalf("raw scanned delta = %d, want 109000", steady.Metrics.FleetEvalHosts)
	}

	// Without an Engine counter delta the recorder count is the fallback.
	flat := buildPhaseReport(phaseSample{Metrics: map[string]int64{}}, phaseSample{Metrics: map[string]int64{}}, rec, nil, nil, time.Second, nil)
	if flat.Metrics.DueRequests != 0 || flat.Metrics.HostsScannedPerDue != 0 {
		t.Fatalf("zero-metric phase = %+v", flat.Metrics)
	}
}

func TestComputeFleetEvalNumbers(t *testing.T) {
	steady := computeFleetEvalNumbers(3240, 40, 3280, 2624000)
	if steady.PerDue != 1.0 {
		t.Fatalf("steady per due = %v, want 1.00", steady.PerDue)
	}
	if steady.PerParams != 1.0 {
		t.Fatalf("steady per params = %v, want 1.00", steady.PerParams)
	}
	if steady.HostsPerEval != 800 {
		t.Fatalf("hosts per eval = %v, want 800", steady.HostsPerEval)
	}
	if steady.Status != "ok" || steady.Note != "" {
		t.Fatalf("steady status = %q / %q", steady.Status, steady.Note)
	}

	// One stray evaluation is tolerated, two are a mismatch.
	if got := computeFleetEvalNumbers(100, 5, 106, 1000); got.Status != "ok" {
		t.Fatalf("one-off status = %q, want ok", got.Status)
	}
	mismatch := computeFleetEvalNumbers(100, 5, 108, 1000)
	if mismatch.Status != "mismatch" || !strings.Contains(mismatch.Note, "leftover +3") {
		t.Fatalf("mismatch = %+v", mismatch)
	}
	if mismatch.PerDue != 1.03 {
		t.Fatalf("mismatch per due = %v, want 1.03", mismatch.PerDue)
	}
	if mismatch.PerParams != 1.6 {
		t.Fatalf("mismatch per params = %v, want 1.6", mismatch.PerParams)
	}

	// Burst and warm-up have no /parameters: the raw ratio is unchanged.
	burst := computeFleetEvalNumbers(800, 0, 800, 640000)
	if burst.PerDue != 1.0 || burst.PerParams != 0 || burst.Status != "n/a" {
		t.Fatalf("burst numbers = %+v", burst)
	}
	if got := computeFleetEvalNumbers(0, 0, 5, 50); got.PerDue != 0 {
		t.Fatalf("zero-due per due = %v, want 0", got.PerDue)
	}
}

func TestGoroutineGuard(t *testing.T) {
	cases := []struct {
		baseline int64
		want     int64
	}{
		{0, 64},
		{4, 64},
		{16, 64},
		{20, 68},
		{100, 148},
	}
	for _, tc := range cases {
		if got := goroutineGuard(tc.baseline); got != tc.want {
			t.Fatalf("goroutineGuard(%d) = %d, want %d", tc.baseline, got, tc.want)
		}
	}
}

func TestEvaluateThresholds(t *testing.T) {
	rep := &report{
		Config: reportConfig{DueRate: 27, ParamsRate: 0.33},
		Phases: map[string]*phaseReport{
			"steady": {
				Due:       &loadStats{Count: 3240, RPS: 26.9, P95Ms: 120, P99Ms: 300},
				Params:    &loadStats{Count: 40, RPS: 0.33, P95Ms: 150},
				Resources: resourceStats{HeapAllocPeak: 100 << 20, HeapAllocRetained: 10 << 20, GoroutinesDeltaPct: 3},
				DB:        dbDelta{RowsPerDue: 5000},
			},
			"burst": {
				Due:    &loadStats{Count: 800, P95Ms: 900},
				Health: &loadStats{Count: 20, MaxMs: 400},
			},
		},
	}
	results := evaluateThresholds(rep)
	if len(results) != 5 {
		t.Fatalf("thresholds = %d, want 5", len(results))
	}
	for _, result := range results {
		if !result.Gated {
			continue
		}
		if !result.Pass {
			t.Fatalf("%s failed: %s", result.ID, result.Observed)
		}
	}
	if got := thresholdByID(results, "S4").Threshold; !strings.Contains(got, "after <= max(64, baseline+48)") ||
		!strings.Contains(got, "retained") {
		t.Fatalf("S4 threshold text = %q", got)
	}
	if got := thresholdByID(results, "S1").Observed; !strings.Contains(got, "achieved 26.90 rps (target 27.00") {
		t.Fatalf("S1 observed text = %q", got)
	}

	rep.Phases["steady"].Due.P95Ms = 400
	rep.Phases["burst"].Due.Errors = 1
	rep.Phases["steady"].Resources.GoroutinesAfter = 100
	results = evaluateThresholds(rep)
	failed := map[string]bool{}
	for _, result := range results {
		if result.Gated && !result.Pass {
			failed[result.ID] = true
		}
	}
	for _, id := range []string{"S1", "S3", "S4"} {
		if !failed[id] {
			t.Fatalf("threshold %s should fail", id)
		}
	}
	if failed["S2"] || failed["S5"] {
		t.Fatalf("unexpected failures: %+v", failed)
	}

	// Goroutines are informational: a small baseline tolerates startup noise
	// up to the 32-goroutine floor, while 2x the baseline still fails.
	rep.Phases["steady"].Resources = resourceStats{GoroutinesBefore: 4, GoroutinesAfter: 7, GoroutinesMax: 71}
	if !thresholdByID(evaluateThresholds(rep), "S4").Pass {
		t.Fatalf("goroutine noise on a small baseline must pass S4")
	}
	rep.Phases["steady"].Resources = resourceStats{GoroutinesBefore: 20, GoroutinesAfter: 69, GoroutinesMax: 69}
	if thresholdByID(evaluateThresholds(rep), "S4").Pass {
		t.Fatalf("goroutines above 2x baseline must fail S4")
	}

	// S4 heap semantics: peak bounds transient GC headroom, retained bounds
	// what the run left behind.
	rep.Phases["steady"].Resources = resourceStats{HeapAllocPeak: 300 << 20, HeapAllocRetained: 1 << 20}
	if thresholdByID(evaluateThresholds(rep), "S4").Pass {
		t.Fatalf("heap peak above 256 MiB must fail S4")
	}
	rep.Phases["steady"].Resources = resourceStats{HeapAllocPeak: 100 << 20, HeapAllocRetained: 100 << 20}
	if thresholdByID(evaluateThresholds(rep), "S4").Pass {
		t.Fatalf("retained heap above 64 MiB must fail S4")
	}

	empty := evaluateThresholds(&report{Phases: map[string]*phaseReport{}})
	for _, result := range empty {
		if result.Pass {
			t.Fatalf("%s passed without samples", result.ID)
		}
		if !result.Gated && result.ID != "S5" {
			t.Fatalf("%s is informational but not S5", result.ID)
		}
	}
}

// TestEvaluateThresholdsRateGate covers the offered-load gates: a run whose
// client under-delivers the configured rate fails even with good latencies.
func TestEvaluateThresholdsRateGate(t *testing.T) {
	rep := &report{
		Config: reportConfig{DueRate: 27, ParamsRate: 0.33},
		Phases: map[string]*phaseReport{
			"steady": {
				Due:    &loadStats{Count: 1800, RPS: 15, P95Ms: 90, P99Ms: 120},
				Params: &loadStats{Count: 20, RPS: 0.2, P95Ms: 80},
			},
			"burst": {
				Due:    &loadStats{Count: 800, P95Ms: 500},
				Health: &loadStats{Count: 20, MaxMs: 100},
			},
		},
	}
	results := evaluateThresholds(rep)
	if thresholdByID(results, "S1").Pass {
		t.Fatalf("15 rps against a 27 rps target must fail S1")
	}
	if thresholdByID(results, "S2").Pass {
		t.Fatalf("0.2 rps against a 0.33 rps target must fail S2")
	}
	if got := gatedThresholdFailures(results); strings.Join(got, ",") != "S1,S2" {
		t.Fatalf("gated failures = %v, want S1,S2", got)
	}

	// Just above the 95% / 90% ratios passes.
	rep.Phases["steady"].Due.RPS = 25.8    // 95.6% of 27
	rep.Phases["steady"].Params.RPS = 0.30 // 90.9% of 0.33
	if got := gatedThresholdFailures(evaluateThresholds(rep)); len(got) != 0 {
		t.Fatalf("at-ratio run must pass, failures = %v", got)
	}

	// -params-rate 0 leaves S2 unconfigured: no rate gate applies.
	rep.Config.ParamsRate = 0
	rep.Phases["steady"].Params = &loadStats{Count: 5, RPS: 0, P95Ms: 80}
	if !thresholdByID(evaluateThresholds(rep), "S2").Pass {
		t.Fatalf("params-rate 0 must not rate-gate S2")
	}
}

// TestThresholdS5Informational pins S5 as informational: it never passes and
// never contributes to the exit code.
func TestThresholdS5Informational(t *testing.T) {
	rep := &report{
		Config: reportConfig{DueRate: 27},
		Phases: map[string]*phaseReport{
			"steady": {
				Due:    &loadStats{Count: 100, RPS: 27, P95Ms: 90, P99Ms: 120},
				Params: &loadStats{Count: 5, RPS: 0.33, P95Ms: 80},
				DB:     dbDelta{RowsPerDue: 25000},
			},
			"burst": {
				Due:    &loadStats{Count: 800, P95Ms: 500},
				Health: &loadStats{Count: 20, MaxMs: 100},
			},
		},
	}
	results := evaluateThresholds(rep)
	s5 := thresholdByID(results, "S5")
	if s5.Gated {
		t.Fatalf("S5 must not be gated")
	}
	if s5.Pass {
		t.Fatalf("S5 pass must stay false (informational)")
	}
	if !strings.Contains(s5.Observed, "10k ceiling") {
		t.Fatalf("S5 observed text = %q, want the 10k context", s5.Observed)
	}
	if failures := gatedThresholdFailures(results); len(failures) != 0 {
		t.Fatalf("S5 must never fail the run: %v", failures)
	}
}

func TestRateGate(t *testing.T) {
	target := 27.0
	if !rateGate(dueRateGateRatio*target, target, dueRateGateRatio) {
		t.Fatalf("exactly 95%% of the target must pass")
	}
	if rateGate(0.94*target, target, dueRateGateRatio) {
		t.Fatalf("94%% of the target must fail")
	}
	if !rateGate(0, 0, paramsRateGateRatio) {
		t.Fatalf("an unconfigured rate must never gate")
	}
	if rateGate(0, 0.33, paramsRateGateRatio) {
		t.Fatalf("zero achieved against a configured rate must fail")
	}
}

func TestGatedThresholdFailures(t *testing.T) {
	results := []thresholdResult{
		{ID: "S1", Pass: false, Gated: true},
		{ID: "S2", Pass: true, Gated: true},
		{ID: "S3", Pass: false, Gated: true},
		{ID: "S4", Pass: true, Gated: true},
		{ID: "S5", Pass: false, Gated: false},
	}
	if got := strings.Join(gatedThresholdFailures(results), ","); got != "S1,S3" {
		t.Fatalf("gated failures = %q, want S1,S3", got)
	}
}

func thresholdByID(results []thresholdResult, id string) thresholdResult {
	for _, result := range results {
		if result.ID == id {
			return result
		}
	}
	return thresholdResult{}
}

func TestBuildResourceStatsPeakRetained(t *testing.T) {
	before := phaseSample{Metrics: map[string]int64{"relando_engine_go_heap_alloc_bytes": 10 << 20, "relando_engine_go_goroutines": 5}}
	after := phaseSample{Metrics: map[string]int64{"relando_engine_go_heap_alloc_bytes": 14 << 20, "relando_engine_go_goroutines": 9}}
	samples := []metricSample{{HeapAlloc: 30 << 20, Goroutines: 12}, {HeapAlloc: 20 << 20, Goroutines: 7}}
	rs := buildResourceStats(before, after, samples)
	if rs.HeapAllocPeak != 30<<20 {
		t.Fatalf("peak = %d, want the sample max 30 MiB", rs.HeapAllocPeak)
	}
	if rs.HeapAllocRetained != 4<<20 {
		t.Fatalf("retained = %d, want after-before 4 MiB", rs.HeapAllocRetained)
	}
	if rs.GoroutinesMax != 12 {
		t.Fatalf("goroutines max = %d, want 12", rs.GoroutinesMax)
	}

	// A window that ends below its start retains nothing, even though the
	// transient peak is high.
	afterLow := phaseSample{Metrics: map[string]int64{"relando_engine_go_heap_alloc_bytes": 8 << 20, "relando_engine_go_goroutines": 4}}
	rs = buildResourceStats(before, afterLow, samples)
	if rs.HeapAllocRetained != 0 {
		t.Fatalf("retained = %d, want 0 (floor)", rs.HeapAllocRetained)
	}
	if rs.HeapAllocPeak != 30<<20 {
		t.Fatalf("peak = %d, want 30 MiB", rs.HeapAllocPeak)
	}
}

func TestNegativeDeltaMarksPhaseInvalid(t *testing.T) {
	before := phaseSample{
		Metrics: map[string]int64{
			"relando_engine_due_requests_total":     1000,
			"relando_engine_fleet_evals_total":      1000,
			"relando_engine_fleet_eval_hosts_total": 800000,
			"relando_engine_go_gc_cycles_total":     500,
		},
		DB: dbCounters{XactCommit: 5000, TupReturned: 1000000},
	}
	after := phaseSample{
		Metrics: map[string]int64{
			// The Engine restarted: counters went backwards.
			"relando_engine_due_requests_total":     10,
			"relando_engine_fleet_evals_total":      10,
			"relando_engine_fleet_eval_hosts_total": 8000,
			"relando_engine_go_gc_cycles_total":     2,
		},
		DB: dbCounters{XactCommit: 100, TupReturned: 50000},
	}
	rec := newRecorder()
	rec.ok(10 * time.Millisecond)
	pr := buildPhaseReport(before, after, rec, nil, nil, time.Second, nil)
	if !pr.Invalid {
		t.Fatalf("negative deltas must mark the phase invalid")
	}
	for _, want := range []string{
		"relando_engine_due_requests_total",
		"relando_engine_fleet_evals_total",
		"relando_engine_go_gc_cycles_total",
		"xact_commit",
		"tup_returned",
		"restarted mid-phase",
	} {
		if !strings.Contains(pr.InvalidNote, want) {
			t.Fatalf("invalid note %q does not name %s", pr.InvalidNote, want)
		}
	}
	if pr.DB.RowsPerDue < 0 || pr.DB.XactsPerDue < 0 || pr.DB.FetchedPerDue < 0 {
		t.Fatalf("negative ratios must not be computed: %+v", pr.DB)
	}
	if pr.DB.TupReturned != -950000 {
		t.Fatalf("raw delta must be preserved, got %d", pr.DB.TupReturned)
	}

	rep := &report{Phases: map[string]*phaseReport{"steady": pr}}
	if got := rep.invalidPhases(); len(got) != 1 || !strings.Contains(got[0], "steady: ") {
		t.Fatalf("invalidPhases = %v", got)
	}
}

func TestRenderMarkdownStatesTotalHosts(t *testing.T) {
	rep := &report{
		StartedAt:       time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC),
		FinishedAt:      time.Date(2026, 11, 17, 10, 2, 0, 0, time.UTC),
		Engine:          "http://127.0.0.1:18080",
		TotalHosts:      803,
		ForeignHosts:    3,
		CatalogEntries:  7,
		ForeignEntries:  1,
		OpenReleases:    2,
		ForeignReleases: 1,
		AllowDirty:      true,
		Warmup:          warmupReport{Hosts: 800, Targets: 800, CoveragePct: 100, ParamsHosts: 5},
		Config:          reportConfig{Hosts: 800, Prefix: "lt"},
		Fixtures:        fixtureReport{Hosts: 800, DueHosts: 600, AlignedHosts: 160, LowAgentHosts: 40, Observations: 4800, JournalRows: 240, Pack: "ext.load.probes@1"},
		Phases: map[string]*phaseReport{
			"warmup": {},
			"steady": {
				Due:     &loadStats{Count: 100, P95Ms: 100, P99Ms: 200, MaxMs: 300, RPS: 27},
				Params:  &loadStats{Count: 3, LatencySamples: 3, P95Ms: 100},
				Metrics: metricsDelta{DueRequests: 100, ParamsRequests: 3, FleetEvals: 103, FleetEvalHosts: 80300, FleetEvalsPerDue: 1, FleetEvalsPerParams: 1, HostsScannedPerDue: 803, HostsScannedPerFleetEval: 780, FleetEvalAttribution: "ok"},
				DB:      dbDelta{TupReturned: 100000, RowsPerDue: 1000},
			},
			"burst": {
				Due:     &loadStats{Count: 800, P95Ms: 900},
				Health:  &loadStats{Count: 20, MaxMs: 400},
				Metrics: metricsDelta{DueRequests: 800, FleetEvals: 800, FleetEvalHosts: 642400, FleetEvalsPerDue: 1, HostsScannedPerDue: 803, HostsScannedPerFleetEval: 803, FleetEvalAttribution: "n/a"},
			},
		},
		Thresholds: []thresholdResult{
			{ID: "S1", Scenario: "/due steady", Threshold: "x", Observed: "y", Pass: true, Gated: true},
			{ID: "S5", Scenario: "DB amplification", Threshold: "z", Observed: "9 000 rows (10k ceiling, informational)", Pass: false, Gated: false},
		},
	}
	out := renderMarkdown(rep)
	for _, want := range []string{
		"total hosts in `rm.host`:** 803",
		"3 non-prefixed",
		"7 active catalog entries (1 non-fixture)",
		"2 open release(s) (1 non-fixture)",
		"**Warm-up:** 800/800 hosts (100.0%), 5 Diagnosis hosts",
		"Hosts scanned per `/due`",
		"Hosts scanned per fleet eval",
		"Fleet evals per `/parameters`",
		"Fleet-eval attribution",
		"S3 `/healthz` during burst",
		"| Retained Δ |",
		"**PASS**",
		"**INFO**",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("markdown missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "| S5 | DB amplification | z | 9 000 rows (10k ceiling, informational) | **FAIL** |") {
		t.Fatalf("S5 must render INFO, not FAIL:\n%s", out)
	}
}

func TestApplyCacheAttribution(t *testing.T) {
	base := computeFleetEvalNumbers(3240, 40, 3280, 2624000)
	if got := applyCacheAttribution(base, metricsDelta{CachePresent: false}); got.Status != base.Status || got.PerDue != base.PerDue {
		t.Fatalf("no cache must keep the per-request attribution: %+v", got)
	}
	cached := applyCacheAttribution(base, metricsDelta{
		CachePresent: true, CacheRecomputes: 120, CacheHits: 3120, CacheMisses: 120, DueRequests: 3240,
	})
	if cached.Status != "cached" {
		t.Fatalf("status = %q, want cached", cached.Status)
	}
	if cached.PerDue < 0.036 || cached.PerDue > 0.038 {
		t.Fatalf("rebuilds per due = %v, want ~0.037", cached.PerDue)
	}
	if cached.PerParams != 0 {
		t.Fatalf("per params = %v, want 0 with the cache", cached.PerParams)
	}
}
