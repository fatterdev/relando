package main

// Report assembly for the fleet-scale load harness: percentile math, Prometheus
// and pg_stat_database deltas, the pre-registered threshold evaluation, and the
// JSON/Markdown evidence output.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type report struct {
	StartedAt       time.Time               `json:"startedAt"`
	FinishedAt      time.Time               `json:"finishedAt"`
	Engine          string                  `json:"engine"`
	TotalHosts      int                     `json:"totalHosts"`
	ForeignHosts    int                     `json:"foreignHosts"`
	CatalogEntries  int                     `json:"catalogEntries"`
	ForeignEntries  int                     `json:"foreignEntries"`
	OpenReleases    int                     `json:"openReleases"`
	ForeignReleases int                     `json:"foreignReleases"`
	AllowDirty      bool                    `json:"allowDirty"`
	Warmup          warmupReport            `json:"warmup"`
	Config          reportConfig            `json:"config"`
	Fixtures        fixtureReport           `json:"fixtures"`
	Phases          map[string]*phaseReport `json:"phases"`
	Thresholds      []thresholdResult       `json:"thresholds"`
	Notes           []string                `json:"notes,omitempty"`
}

// warmupReport records how much of the fleet was warmed before measuring: a
// low-coverage warm-up leaves cold caches in the S1 sample.
type warmupReport struct {
	Hosts       int     `json:"hosts"`
	Targets     int     `json:"targets"`
	CoveragePct float64 `json:"coveragePct"`
	ParamsHosts int     `json:"paramsHosts"`
}

type reportConfig struct {
	Hosts              int     `json:"hosts"`
	Releases           int     `json:"releases"`
	DueRate            float64 `json:"dueRate"`
	DueConcurrency     int     `json:"dueConcurrency"`
	ParamsRate         float64 `json:"paramsRate"`
	DurationSeconds    float64 `json:"durationSeconds"`
	Burst              int     `json:"burst"`
	BurstConcurrency   int     `json:"burstConcurrency"`
	BurstWindowSeconds float64 `json:"burstWindowSeconds"`
	WarmupSeconds      float64 `json:"warmupSeconds"`
	Prefix             string  `json:"prefix"`
	Keep               bool    `json:"keep"`
}

type fixtureReport struct {
	Hosts         int      `json:"hosts"`
	Releases      int      `json:"releases"`
	ReleaseIDs    []string `json:"releaseIds,omitempty"`
	DueHosts      int      `json:"dueHosts"`
	AlignedHosts  int      `json:"alignedHosts"`
	LowAgentHosts int      `json:"lowAgentHosts"`
	Observations  int      `json:"observations"`
	JournalRows   int      `json:"journalRows"`
	Pack          string   `json:"pack"`
	ReleaseID     string   `json:"releaseId"`
	Entries       []string `json:"entries"`
}

type loadStats struct {
	Count          int          `json:"count"`
	Errors         int          `json:"errors"`
	ErrorSamples   []string     `json:"errorSamples,omitempty"`
	LatencySamples int          `json:"latencySamples"`
	RPS            float64      `json:"rps"`
	P50Ms          float64      `json:"p50Ms"`
	P95Ms          float64      `json:"p95Ms"`
	P99Ms          float64      `json:"p99Ms"`
	MaxMs          float64      `json:"maxMs"`
	Slow           []slowSample `json:"slowSamples,omitempty"`
}

type metricsDelta struct {
	DueRequests              int64   `json:"dueRequests"`
	ParamsRequests           int64   `json:"paramsRequests"`
	FleetEvals               int64   `json:"fleetEvals"`
	FleetEvalHosts           int64   `json:"fleetEvalHosts"`
	FleetEvalsPerDue         float64 `json:"fleetEvalsPerDue"`
	FleetEvalsPerParams      float64 `json:"fleetEvalsPerParams"`
	HostsScannedPerDue       float64 `json:"hostsScannedPerDue"`
	HostsScannedPerFleetEval float64 `json:"hostsScannedPerFleetEval"`
	FleetEvalAttribution     string  `json:"fleetEvalAttribution"`
	FleetEvalAttributionNote string  `json:"fleetEvalAttributionNote,omitempty"`
	CacheHits                int64   `json:"cacheHits"`
	CacheMisses              int64   `json:"cacheMisses"`
	CacheRecomputes          int64   `json:"cacheRecomputes"`
	CacheStaleServes         int64   `json:"cacheStaleServes"`
	CacheBuildErrors         int64   `json:"cacheBuildErrors"`
	CachePresent             bool    `json:"cachePresent"`
	CacheHitsPerDue          float64 `json:"cacheHitsPerDue"`
	CacheRecomputesPerSecond float64 `json:"cacheRecomputesPerSecond"`
	CacheBuildMillis         int64   `json:"cacheBuildMillis"`

	GCCycles int64 `json:"gcCycles"`
}

type resourceStats struct {
	HeapAllocBefore    int64   `json:"heapAllocBeforeBytes"`
	HeapAllocAfter     int64   `json:"heapAllocAfterBytes"`
	HeapAllocPeak      int64   `json:"heapAllocPeakBytes"`
	HeapAllocRetained  int64   `json:"heapAllocRetainedBytes"`
	HeapSysAfter       int64   `json:"heapSysAfterBytes"`
	SysAfter           int64   `json:"sysAfterBytes"`
	GoroutinesBefore   int64   `json:"goroutinesBefore"`
	GoroutinesAfter    int64   `json:"goroutinesAfter"`
	GoroutinesMax      int64   `json:"goroutinesMax"`
	GoroutinesDeltaPct float64 `json:"goroutinesDeltaPct"`
}

type dbDelta struct {
	XactCommit    int64   `json:"xactCommit"`
	TupReturned   int64   `json:"tupReturned"`
	TupFetched    int64   `json:"tupFetched"`
	TupInserted   int64   `json:"tupInserted"`
	TupUpdated    int64   `json:"tupUpdated"`
	BlksRead      int64   `json:"blksRead"`
	BlksHit       int64   `json:"blksHit"`
	RowsPerDue    float64 `json:"tupReturnedPerDue"`
	FetchedPerDue float64 `json:"tupFetchedPerDue"`
	XactsPerDue   float64 `json:"xactCommitPerDue"`
}

type phaseReport struct {
	DurationSeconds float64       `json:"durationSeconds"`
	Invalid         bool          `json:"invalid"`
	InvalidNote     string        `json:"invalidNote,omitempty"`
	Due             *loadStats    `json:"due,omitempty"`
	Params          *loadStats    `json:"params,omitempty"`
	Health          *loadStats    `json:"health,omitempty"`
	Metrics         metricsDelta  `json:"metricsDelta"`
	Resources       resourceStats `json:"resources"`
	DB              dbDelta       `json:"dbDelta"`
}

type thresholdResult struct {
	ID        string `json:"id"`
	Scenario  string `json:"scenario"`
	Threshold string `json:"threshold"`
	Observed  string `json:"observed"`
	Pass      bool   `json:"pass"`
	// Gated reports whether the threshold contributes to the exit code. S5 is
	// informational (pass is always false) and never fails a run.
	Gated bool `json:"gated"`
}

// dbCounters is one pg_stat_database snapshot for the lab database.
type dbCounters struct {
	XactCommit  int64
	TupReturned int64
	TupFetched  int64
	TupInserted int64
	TupUpdated  int64
	BlksRead    int64
	BlksHit     int64
}

func readDBCounters(ctx context.Context, pool *pgxpool.Pool) (dbCounters, error) {
	var c dbCounters
	err := pool.QueryRow(ctx, `
		SELECT COALESCE(sum(xact_commit),0), COALESCE(sum(tup_returned),0), COALESCE(sum(tup_fetched),0),
		       COALESCE(sum(tup_inserted),0), COALESCE(sum(tup_updated),0),
		       COALESCE(sum(blks_read),0), COALESCE(sum(blks_hit),0)
		FROM pg_stat_database
		WHERE datname = current_database()`).
		Scan(&c.XactCommit, &c.TupReturned, &c.TupFetched, &c.TupInserted, &c.TupUpdated, &c.BlksRead, &c.BlksHit)
	if err != nil {
		return dbCounters{}, err
	}
	return c, nil
}

func (c dbCounters) minus(prev dbCounters) dbCounters {
	return dbCounters{
		XactCommit:  c.XactCommit - prev.XactCommit,
		TupReturned: c.TupReturned - prev.TupReturned,
		TupFetched:  c.TupFetched - prev.TupFetched,
		TupInserted: c.TupInserted - prev.TupInserted,
		TupUpdated:  c.TupUpdated - prev.TupUpdated,
		BlksRead:    c.BlksRead - prev.BlksRead,
		BlksHit:     c.BlksHit - prev.BlksHit,
	}
}

// parsePrometheusText reads the unlabeled series the harness samples. Labeled
// series are skipped because they are not part of the evidence.
func parsePrometheusText(text string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// The value is the last field; label values may contain spaces.
		split := strings.LastIndexByte(line, ' ')
		if split <= 0 {
			return nil, fmt.Errorf("malformed metrics line %q", line)
		}
		series := line[:split]
		valueText := strings.TrimSpace(line[split+1:])
		if strings.Contains(series, "{") {
			continue
		}
		value, err := strconv.ParseInt(valueText, 10, 64)
		if err != nil {
			parsed, ferr := strconv.ParseFloat(valueText, 64)
			if ferr != nil {
				return nil, fmt.Errorf("metrics line %q: %w", line, err)
			}
			value = int64(parsed)
		}
		out[series] = value
	}
	return out, nil
}

func metricDelta(before, after map[string]int64, name string) int64 {
	return after[name] - before[name]
}

func metricGauge(m map[string]int64, name string) int64 {
	return m[name]
}

// perRequest is the per-request ratio; a zero denominator yields zero.
func perRequest(total, requests int64) float64 {
	if requests <= 0 {
		return 0
	}
	return float64(total) / float64(requests)
}

// perRequestValue is perRequest for a ratio that is already fractional (for
// example a host count net of another phase's share).
func perRequestValue(total float64, requests int64) float64 {
	if requests <= 0 {
		return 0
	}
	return total / float64(requests)
}

// percentile returns the nearest-rank percentile of sorted samples (p in 0..100).
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	idx := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func buildLoadStats(rec *recorder, duration time.Duration) *loadStats {
	latencies, errs, samples, slow := rec.snapshot()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	count := len(latencies) + errs
	st := &loadStats{
		Count:          count,
		Errors:         errs,
		ErrorSamples:   samples,
		LatencySamples: len(latencies),
		Slow:           slow,
	}
	if duration > 0 {
		st.RPS = float64(count) / duration.Seconds()
	}
	if len(latencies) > 0 {
		st.P50Ms = durationMs(percentile(latencies, 50))
		st.P95Ms = durationMs(percentile(latencies, 95))
		st.P99Ms = durationMs(percentile(latencies, 99))
		st.MaxMs = durationMs(latencies[len(latencies)-1])
	}
	return st
}

func durationMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

// buildResourceStats derives the S4 signals from the steady window:
//
//   - peak is max(samples, before, after): the highest HeapAlloc the runtime
//     reported during the window (what the 256 MiB budget bounds);
//   - retained is after-before floored at 0: what the run left behind after the
//     last GC (what the 64 MiB budget bounds). The old "growth = peak-before"
//     conflated transient GC headroom with a leak.
func buildResourceStats(before, after phaseSample, samples []metricSample) resourceStats {
	rs := resourceStats{
		HeapAllocBefore:  metricGauge(before.Metrics, "relando_engine_go_heap_alloc_bytes"),
		HeapAllocAfter:   metricGauge(after.Metrics, "relando_engine_go_heap_alloc_bytes"),
		HeapSysAfter:     metricGauge(after.Metrics, "relando_engine_go_heap_sys_bytes"),
		SysAfter:         metricGauge(after.Metrics, "relando_engine_go_sys_bytes"),
		GoroutinesBefore: metricGauge(before.Metrics, "relando_engine_go_goroutines"),
		GoroutinesAfter:  metricGauge(after.Metrics, "relando_engine_go_goroutines"),
	}
	rs.HeapAllocPeak = rs.HeapAllocBefore
	if rs.HeapAllocAfter > rs.HeapAllocPeak {
		rs.HeapAllocPeak = rs.HeapAllocAfter
	}
	rs.GoroutinesMax = rs.GoroutinesBefore
	if rs.GoroutinesAfter > rs.GoroutinesMax {
		rs.GoroutinesMax = rs.GoroutinesAfter
	}
	for _, sample := range samples {
		if sample.HeapAlloc > rs.HeapAllocPeak {
			rs.HeapAllocPeak = sample.HeapAlloc
		}
		if sample.Goroutines > rs.GoroutinesMax {
			rs.GoroutinesMax = sample.Goroutines
		}
	}
	rs.HeapAllocRetained = rs.HeapAllocAfter - rs.HeapAllocBefore
	if rs.HeapAllocRetained < 0 {
		rs.HeapAllocRetained = 0
	}
	if rs.GoroutinesBefore > 0 {
		rs.GoroutinesDeltaPct = 100 * float64(rs.GoroutinesAfter-rs.GoroutinesBefore) / float64(rs.GoroutinesBefore)
	}
	return rs
}

func buildMetricsDelta(before, after phaseSample) metricsDelta {
	_, cachePresent := after.Metrics["relando_engine_fleet_cache_recomputes_total"]
	return metricsDelta{
		DueRequests:      metricDelta(before.Metrics, after.Metrics, "relando_engine_due_requests_total"),
		FleetEvals:       metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_evals_total"),
		FleetEvalHosts:   metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_eval_hosts_total"),
		GCCycles:         metricDelta(before.Metrics, after.Metrics, "relando_engine_go_gc_cycles_total"),
		CachePresent:     cachePresent,
		CacheHits:        metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_cache_hits_total"),
		CacheMisses:      metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_cache_misses_total"),
		CacheRecomputes:  metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_cache_recomputes_total"),
		CacheStaleServes: metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_cache_stale_serves_total"),
		CacheBuildErrors: metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_cache_build_errors_total"),
		CacheBuildMillis: metricGauge(after.Metrics, "relando_engine_fleet_cache_build_millis"),
	}
}

// fleetEvalNumbers is the per-request split of the fleet-evaluation counters.
type fleetEvalNumbers struct {
	PerDue       float64
	PerParams    float64
	HostsPerEval float64
	Status       string
	Note         string
}

// computeFleetEvalNumbers splits the fleet-evaluation delta between /due and
// /parameters traffic. Every successful /parameters request performs exactly
// one fleet evaluation, so the steady phase subtracts those before dividing by
// /due requests. The leftover is asserted against the /parameters count within
// one request; a mismatch fails the phase report (never the run). With no
// /parameters traffic (warm-up, burst, or -params-rate 0) the raw ratio is
// unchanged and the status is "n/a".
func computeFleetEvalNumbers(dueRequests, paramsOK, fleetEvals, fleetEvalHosts int64) fleetEvalNumbers {
	numbers := fleetEvalNumbers{Status: "n/a"}
	dueOnly := fleetEvals
	if paramsOK > 0 && fleetEvals >= paramsOK {
		dueOnly -= paramsOK
	}
	numbers.PerDue = perRequest(dueOnly, dueRequests)
	numbers.HostsPerEval = perRequest(fleetEvalHosts, fleetEvals)
	if paramsOK <= 0 {
		return numbers
	}
	numbers.PerParams = perRequest(fleetEvals-dueRequests, paramsOK)
	leftover := fleetEvals - dueRequests - paramsOK
	if leftover >= -1 && leftover <= 1 {
		numbers.Status = "ok"
		return numbers
	}
	numbers.Status = "mismatch"
	numbers.Note = fmt.Sprintf("leftover %+d evals vs %d /parameters requests", leftover, paramsOK)
	return numbers
}

// applyCacheAttribution replaces the per-request fleet-eval attribution when
// the Engine exposes the fleet cache. With the cache, fleet evaluations are
// rebuilds (a handful per second), not one per request, so the /due ÷ /parameters
// split no longer applies. The raw recompute count and the hosts per rebuild
// stay authoritative.
func applyCacheAttribution(numbers fleetEvalNumbers, delta metricsDelta) fleetEvalNumbers {
	if !delta.CachePresent {
		return numbers
	}
	numbers.PerDue = perRequest(delta.CacheRecomputes, delta.DueRequests)
	numbers.PerParams = 0
	numbers.Status = "cached"
	numbers.Note = fmt.Sprintf("fleet cache active: %d rebuilds, %d hits, %d misses", delta.CacheRecomputes, delta.CacheHits, delta.CacheMisses)
	return numbers
}

// goroutineGuard is the coarse leak bound for goroutines during the steady
// window: max(64, baseline+48). It deliberately allows the transient
// per-connection and per-request goroutines the load itself creates (32
// concurrent clients produced 71 goroutines on the 2026-11-17 run); a real
// leak keeps growing after the load and exceeds this bound by an order of
// magnitude. The raw before/after/max values stay in the report.
func goroutineGuard(baseline int64) int64 {
	guard := baseline + 48
	if guard < 64 {
		guard = 64
	}
	return guard
}

// negativeDeltaNote reports the counters that went backwards inside one phase.
// Engine counters and pg_stat_database counters only decrease when the process
// restarted mid-phase; a silent negative ratio would poison the evidence.
func negativeDeltaNote(before, after phaseSample) (bool, string) {
	var bad []string
	check := func(name string, delta int64) {
		if delta < 0 {
			bad = append(bad, fmt.Sprintf("%s %+d", name, delta))
		}
	}
	check("relando_engine_due_requests_total", metricDelta(before.Metrics, after.Metrics, "relando_engine_due_requests_total"))
	check("relando_engine_fleet_evals_total", metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_evals_total"))
	check("relando_engine_fleet_eval_hosts_total", metricDelta(before.Metrics, after.Metrics, "relando_engine_fleet_eval_hosts_total"))
	check("relando_engine_go_gc_cycles_total", metricDelta(before.Metrics, after.Metrics, "relando_engine_go_gc_cycles_total"))
	db := after.DB.minus(before.DB)
	check("xact_commit", db.XactCommit)
	check("tup_returned", db.TupReturned)
	check("tup_fetched", db.TupFetched)
	check("tup_inserted", db.TupInserted)
	check("tup_updated", db.TupUpdated)
	check("blks_read", db.BlksRead)
	check("blks_hit", db.BlksHit)
	if len(bad) == 0 {
		return false, ""
	}
	return true, "negative counter delta (" + strings.Join(bad, ", ") + "): the Engine or Postgres restarted mid-phase"
}

// buildPhaseReport assembles one phase. dueRequests is the /due denominator:
// the Engine counter delta is authoritative, the recorder count is the fallback.
func buildPhaseReport(
	before, after phaseSample,
	dueRec, paramsRec, healthRec *recorder,
	duration time.Duration,
	samples []metricSample,
) *phaseReport {
	pr := &phaseReport{
		DurationSeconds: duration.Seconds(),
		Metrics:         buildMetricsDelta(before, after),
		Resources:       buildResourceStats(before, after, samples),
	}
	pr.Invalid, pr.InvalidNote = negativeDeltaNote(before, after)
	if dueRec != nil {
		pr.Due = buildLoadStats(dueRec, duration)
	}
	if paramsRec != nil {
		pr.Params = buildLoadStats(paramsRec, duration)
	}
	if healthRec != nil {
		pr.Health = buildLoadStats(healthRec, duration)
	}
	dueRequests := pr.Metrics.DueRequests
	if dueRequests <= 0 && pr.Due != nil {
		dueRequests = int64(pr.Due.Count)
	}
	paramsOK := int64(0)
	if pr.Params != nil {
		paramsOK = int64(pr.Params.LatencySamples)
	}
	numbers := computeFleetEvalNumbers(dueRequests, paramsOK, pr.Metrics.FleetEvals, pr.Metrics.FleetEvalHosts)
	numbers = applyCacheAttribution(numbers, pr.Metrics)
	pr.Metrics.ParamsRequests = paramsOK
	pr.Metrics.FleetEvalsPerDue = numbers.PerDue
	pr.Metrics.FleetEvalsPerParams = numbers.PerParams
	pr.Metrics.CacheHitsPerDue = perRequest(pr.Metrics.CacheHits, dueRequests)
	if duration > 0 {
		pr.Metrics.CacheRecomputesPerSecond = float64(pr.Metrics.CacheRecomputes) / duration.Seconds()
	}
	// /parameters runs the same fleet evaluation, so its scanned hosts are not
	// attributable to /due; net them out before dividing (raw deltas stay).
	netScanned := float64(pr.Metrics.FleetEvalHosts)
	if paramsOK > 0 && numbers.HostsPerEval > 0 {
		netScanned -= float64(paramsOK) * numbers.HostsPerEval
	}
	if netScanned < 0 {
		netScanned = 0
	}
	pr.Metrics.HostsScannedPerDue = perRequestValue(netScanned, dueRequests)
	pr.Metrics.HostsScannedPerFleetEval = numbers.HostsPerEval
	pr.Metrics.FleetEvalAttribution = numbers.Status
	pr.Metrics.FleetEvalAttributionNote = numbers.Note
	db := after.DB.minus(before.DB)
	pr.DB = dbDelta{
		XactCommit:    db.XactCommit,
		TupReturned:   db.TupReturned,
		TupFetched:    db.TupFetched,
		TupInserted:   db.TupInserted,
		TupUpdated:    db.TupUpdated,
		BlksRead:      db.BlksRead,
		BlksHit:       db.BlksHit,
		RowsPerDue:    nonNegativeRatio(db.TupReturned, dueRequests),
		FetchedPerDue: nonNegativeRatio(db.TupFetched, dueRequests),
		XactsPerDue:   nonNegativeRatio(db.XactCommit, dueRequests),
	}
	return pr
}

// nonNegativeRatio is perRequest that refuses to report a negative ratio: a
// restarted counter has no meaningful per-request value, and the phase is
// already marked invalid.
func nonNegativeRatio(total, requests int64) float64 {
	if total < 0 {
		return 0
	}
	return perRequest(total, requests)
}

// invalidPhases lists the phases whose counters went backwards.
func (rep *report) invalidPhases() []string {
	var out []string
	for _, name := range []string{"warmup", "steady", "burst"} {
		if p := rep.Phases[name]; p != nil && p.Invalid {
			out = append(out, name+": "+p.InvalidNote)
		}
	}
	return out
}

// gatedThresholdFailures returns the gated threshold ids that failed, in plan
// order. Informational thresholds (S5) never appear.
func gatedThresholdFailures(results []thresholdResult) []string {
	var out []string
	for _, result := range results {
		if result.Gated && !result.Pass {
			out = append(out, result.ID)
		}
	}
	return out
}

const (
	thresholdDueP95Ms      = 300
	thresholdDueP99Ms      = 800
	thresholdParamsP95Ms   = 400
	thresholdBurstP95Ms    = 2000
	thresholdHealthMaxMs   = 1000
	thresholdHeapPeakBytes = 256 << 20
	thresholdHeapRetained  = 64 << 20
	thresholdRowsPerDue    = 10000
	// The rate gates require the achieved load to cover the configured rate: a
	// client that under-delivers has not measured the fleet, even when the few
	// requests it sent were fast.
	dueRateGateRatio    = 0.95
	paramsRateGateRatio = 0.90
)

const s4ThresholdText = "heap peak <= 256 MiB, retained <= 64 MiB; goroutines leak guard after <= max(64, baseline+48)"

// rateGate reports whether an achieved rate covers the configured target.
// A zero target (phase not configured) is never gated.
func rateGate(achieved, target, ratio float64) bool {
	if target <= 0 {
		return true
	}
	return achieved >= ratio*target
}

// evaluateThresholds applies the plan's pre-registered budgets to one run.
// S1-S4 are gated; S5 is informational (Pass stays false, Gated is false).
func evaluateThresholds(rep *report) []thresholdResult {
	steady := rep.Phases["steady"]
	burst := rep.Phases["burst"]
	var out []thresholdResult
	add := func(id, scenario, threshold, observed string, pass, gated bool) {
		out = append(out, thresholdResult{ID: id, Scenario: scenario, Threshold: threshold, Observed: observed, Pass: pass, Gated: gated})
	}

	var steadyDue *loadStats
	var steadyParams *loadStats
	if steady != nil {
		steadyDue = steady.Due
		steadyParams = steady.Params
	}
	if steadyDue == nil || steadyDue.Count == 0 {
		add("S1", "/due steady", s1ThresholdText, "no requests", false, true)
	} else {
		observed := fmt.Sprintf("p95 %.1f ms, p99 %.1f ms, %d errors, achieved %.2f rps (target %.2f, >= 95%%)",
			steadyDue.P95Ms, steadyDue.P99Ms, steadyDue.Errors, steadyDue.RPS, rep.Config.DueRate)
		add("S1", "/due steady", s1ThresholdText, observed,
			steadyDue.P95Ms <= thresholdDueP95Ms && steadyDue.P99Ms <= thresholdDueP99Ms && steadyDue.Errors == 0 &&
				rateGate(steadyDue.RPS, rep.Config.DueRate, dueRateGateRatio), true)
	}
	if steadyParams == nil || steadyParams.Count == 0 {
		add("S2", "/parameters steady", s2ThresholdText, "no requests", false, true)
	} else {
		observed := fmt.Sprintf("p95 %.1f ms, %d errors, achieved %.2f rps (target %.2f, >= 90%%)",
			steadyParams.P95Ms, steadyParams.Errors, steadyParams.RPS, rep.Config.ParamsRate)
		add("S2", "/parameters steady", s2ThresholdText, observed,
			steadyParams.P95Ms <= thresholdParamsP95Ms && steadyParams.Errors == 0 &&
				rateGate(steadyParams.RPS, rep.Config.ParamsRate, paramsRateGateRatio), true)
	}
	if burst == nil || burst.Due == nil || burst.Due.Count == 0 {
		add("S3", "burst /due", "p95 <= 2 s, 0 errors, /healthz <= 1 s", "no requests", false, true)
	} else {
		healthMax := 0.0
		healthErrors := 0
		if burst.Health != nil {
			healthMax = burst.Health.MaxMs
			healthErrors = burst.Health.Errors
		}
		observed := fmt.Sprintf("p95 %.1f ms, %d errors, healthz max %.1f ms, %d health errors",
			burst.Due.P95Ms, burst.Due.Errors, healthMax, healthErrors)
		add("S3", "burst /due", "p95 <= 2 s, 0 errors, /healthz <= 1 s", observed,
			burst.Due.P95Ms <= thresholdBurstP95Ms && burst.Due.Errors == 0 &&
				burst.Health != nil && burst.Health.Count > 0 && healthMax <= thresholdHealthMaxMs && healthErrors == 0, true)
	}
	if steady == nil {
		add("S4", "resources", s4ThresholdText, "no sample", false, true)
	} else {
		rs := steady.Resources
		guard := goroutineGuard(rs.GoroutinesBefore)
		observed := fmt.Sprintf("heap peak %.1f MiB, retained %.1f MiB, goroutines before/after/max %d/%d/%d (guard %d)",
			float64(rs.HeapAllocPeak)/(1<<20), float64(rs.HeapAllocRetained)/(1<<20),
			rs.GoroutinesBefore, rs.GoroutinesAfter, rs.GoroutinesMax, guard)
		add("S4", "resources", s4ThresholdText, observed,
			rs.HeapAllocPeak <= thresholdHeapPeakBytes && rs.HeapAllocRetained <= thresholdHeapRetained &&
				rs.GoroutinesAfter <= guard, true)
	}
	if steady == nil || steadyDue == nil || steadyDue.Count == 0 {
		add("S5", "DB amplification", s5ThresholdText, "no sample", false, false)
	} else {
		observed := fmt.Sprintf("%.1f rows returned per /due (%.0fk ceiling, informational)",
			steady.DB.RowsPerDue, float64(thresholdRowsPerDue)/1000)
		add("S5", "DB amplification", s5ThresholdText, observed, false, false)
	}
	return out
}

const (
	s1ThresholdText = "p95 <= 300 ms, p99 <= 800 ms, 0 errors, achieved >= 95% of -due-rate"
	s2ThresholdText = "p95 <= 400 ms, 0 errors, achieved >= 90% of -params-rate"
	s5ThresholdText = "<= 10k rows returned per /due (informational, not gated)"
)

// writeReport writes the JSON and Markdown evidence and always prints the
// Markdown table to stdout.
func writeReport(rep *report, jsonPath, markdownPath string, stdout io.Writer) error {
	markdown := renderMarkdown(rep)
	if markdownPath != "" {
		if err := os.MkdirAll(filepath.Dir(markdownPath), 0o755); err != nil {
			return fmt.Errorf("create markdown directory: %w", err)
		}
		if err := os.WriteFile(markdownPath, []byte(markdown), 0o644); err != nil {
			return fmt.Errorf("write markdown report: %w", err)
		}
	}
	if jsonPath != "" {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal JSON report: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
			return fmt.Errorf("create JSON directory: %w", err)
		}
		if err := os.WriteFile(jsonPath, append(raw, '\n'), 0o644); err != nil {
			return fmt.Errorf("write JSON report: %w", err)
		}
	}
	if _, err := io.WriteString(stdout, markdown); err != nil {
		return fmt.Errorf("write stdout report: %w", err)
	}
	return nil
}

func renderMarkdown(rep *report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet-scale `/due` load test — lab run\n\n")
	fmt.Fprintf(&b, "- **Engine:** `%s`\n", rep.Engine)
	fmt.Fprintf(&b, "- **Fleet:** %d harness hosts (`%s-*`); **total hosts in `rm.host`:** %d",
		rep.Fixtures.Hosts, rep.Config.Prefix, rep.TotalHosts)
	if rep.ForeignHosts > 0 {
		fmt.Fprintf(&b, " (%d non-prefixed, allowed with `-allow-dirty`)", rep.ForeignHosts)
	}
	fmt.Fprintf(&b, "\n- **Control plane:** %d active catalog entries", rep.CatalogEntries)
	if rep.ForeignEntries > 0 {
		fmt.Fprintf(&b, " (%d non-fixture)", rep.ForeignEntries)
	}
	fmt.Fprintf(&b, ", %d open release(s)", rep.OpenReleases)
	if rep.ForeignReleases > 0 {
		fmt.Fprintf(&b, " (%d non-fixture)", rep.ForeignReleases)
	}
	fmt.Fprintf(&b, "\n- **Warm-up:** %d/%d hosts (%.1f%%), %d Diagnosis hosts",
		rep.Warmup.Hosts, rep.Warmup.Targets, rep.Warmup.CoveragePct, rep.Warmup.ParamsHosts)
	fmt.Fprintf(&b, "\n- **Burst:** %d requests issued over %.1f s with %d concurrent clients\n",
		rep.Config.Burst, rep.Config.BurstWindowSeconds, rep.Config.BurstConcurrency)
	fmt.Fprintf(&b, "- **Run:** %s → %s (%.1f s)\n",
		rep.StartedAt.Format(time.RFC3339), rep.FinishedAt.Format(time.RFC3339),
		rep.FinishedAt.Sub(rep.StartedAt).Seconds())
	fmt.Fprintf(&b, "- **Fixture:** pack `%s`, %d open release(s) (%s), %d due / %d aligned / %d below the agent floor, "+
		"%d observations, %d applied journal rows\n\n",
		rep.Fixtures.Pack, rep.Fixtures.Releases, strings.Join(rep.Fixtures.ReleaseIDs, ", "),
		rep.Fixtures.DueHosts, rep.Fixtures.AlignedHosts,
		rep.Fixtures.LowAgentHosts, rep.Fixtures.Observations, rep.Fixtures.JournalRows)

	fmt.Fprintf(&b, "## Latency\n\n")
	fmt.Fprintf(&b, "| Phase | Requests | Errors | RPS | p50 | p95 | p99 | max |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---:|---:|---:|---:|---:|\n")
	if warm := rep.Phases["warmup"]; warm != nil {
		writeLatencyRow(&b, "S0 warm-up `/due`", warm.Due)
	}
	steady := rep.Phases["steady"]
	if steady != nil {
		writeLatencyRow(&b, "S1 `/due` steady", steady.Due)
		writeLatencyRow(&b, "S2 `/parameters` steady", steady.Params)
	}
	if burst := rep.Phases["burst"]; burst != nil {
		writeLatencyRow(&b, "S3 `/due` burst", burst.Due)
		writeLatencyRow(&b, "S3 `/healthz` during burst", burst.Health)
	}
	slow := map[string]*loadStats{}
	if steady != nil {
		slow["S1 `/due`"] = steady.Due
		slow["S2 `/parameters`"] = steady.Params
	}
	if burst := rep.Phases["burst"]; burst != nil {
		slow["S3 `/due` burst"] = burst.Due
	}
	writeSlowSamples(&b, slow)

	fmt.Fprintf(&b, "\n## Fleet evaluation\n\n")
	fmt.Fprintf(&b, "| Metric | Steady (S1+S2) | Burst (S3) |\n")
	fmt.Fprintf(&b, "|---|---:|---:|\n")
	if steady != nil && rep.Phases["burst"] != nil {
		burst := rep.Phases["burst"]
		fmt.Fprintf(&b, "| `/due` requests (Engine counter Δ) | %d | %d |\n",
			steady.Metrics.DueRequests, burst.Metrics.DueRequests)
		fmt.Fprintf(&b, "| `/parameters` requests (successful) | %d | %d |\n",
			steady.Metrics.ParamsRequests, burst.Metrics.ParamsRequests)
		fmt.Fprintf(&b, "| Fleet evaluations Δ | %d | %d |\n", steady.Metrics.FleetEvals, burst.Metrics.FleetEvals)
		fmt.Fprintf(&b, "| Hosts scanned Δ | %d | %d |\n", steady.Metrics.FleetEvalHosts, burst.Metrics.FleetEvalHosts)
		fmt.Fprintf(&b, "| Fleet evals per `/due` (net of `/parameters`) | %.2f | %.2f |\n",
			steady.Metrics.FleetEvalsPerDue, burst.Metrics.FleetEvalsPerDue)
		fmt.Fprintf(&b, "| Fleet evals per `/parameters` | %s | %s |\n",
			perParamsCell(steady.Metrics), perParamsCell(burst.Metrics))
		fmt.Fprintf(&b, "| Hosts scanned per `/due` | %.1f | %.1f |\n",
			steady.Metrics.HostsScannedPerDue, burst.Metrics.HostsScannedPerDue)
		fmt.Fprintf(&b, "| Hosts scanned per fleet eval | %.1f | %.1f |\n",
			steady.Metrics.HostsScannedPerFleetEval, burst.Metrics.HostsScannedPerFleetEval)
		fmt.Fprintf(&b, "| Fleet-eval attribution | %s | %s |\n",
			steady.Metrics.FleetEvalAttribution, burst.Metrics.FleetEvalAttribution)
		if steady.Metrics.CachePresent || burst.Metrics.CachePresent {
			fmt.Fprintf(&b, "| Fleet cache hits Δ | %d | %d |\n", steady.Metrics.CacheHits, burst.Metrics.CacheHits)
			fmt.Fprintf(&b, "| Fleet cache misses Δ | %d | %d |\n", steady.Metrics.CacheMisses, burst.Metrics.CacheMisses)
			fmt.Fprintf(&b, "| Fleet cache rebuilds Δ | %d | %d |\n", steady.Metrics.CacheRecomputes, burst.Metrics.CacheRecomputes)
			fmt.Fprintf(&b, "| Cache hits per `/due` | %.2f | %.2f |\n", steady.Metrics.CacheHitsPerDue, burst.Metrics.CacheHitsPerDue)
			fmt.Fprintf(&b, "| Cache rebuilds per second | %.3f | %.3f |\n", steady.Metrics.CacheRecomputesPerSecond, burst.Metrics.CacheRecomputesPerSecond)
			fmt.Fprintf(&b, "| Cache stale serves Δ | %d | %d |\n", steady.Metrics.CacheStaleServes, burst.Metrics.CacheStaleServes)
			fmt.Fprintf(&b, "| Cache build errors Δ | %d | %d |\n", steady.Metrics.CacheBuildErrors, burst.Metrics.CacheBuildErrors)
			fmt.Fprintf(&b, "| Last cache build | %d ms | %d ms |\n", steady.Metrics.CacheBuildMillis, burst.Metrics.CacheBuildMillis)
		}
	}

	fmt.Fprintf(&b, "\n## Resources (steady window)\n\n")
	if steady != nil {
		rs := steady.Resources
		fmt.Fprintf(&b, "| Metric | Before | After | Peak | Retained Δ |\n")
		fmt.Fprintf(&b, "|---|---:|---:|---:|---:|\n")
		fmt.Fprintf(&b, "| Go heap alloc | %.1f MiB | %.1f MiB | %.1f MiB | %+.1f MiB |\n",
			mib(rs.HeapAllocBefore), mib(rs.HeapAllocAfter), mib(rs.HeapAllocPeak), mib(rs.HeapAllocRetained))
		fmt.Fprintf(&b, "| Go heap sys | — | %.1f MiB | — | — |\n", mib(rs.HeapSysAfter))
		fmt.Fprintf(&b, "| Go sys | — | %.1f MiB | — | — |\n", mib(rs.SysAfter))
		fmt.Fprintf(&b, "| Goroutines | %d | %d | %d | %+.1f%% |\n",
			rs.GoroutinesBefore, rs.GoroutinesAfter, rs.GoroutinesMax, rs.GoroutinesDeltaPct)
		fmt.Fprintf(&b, "| GC cycles Δ | — | — | — | %d |\n", steady.Metrics.GCCycles)
	}

	fmt.Fprintf(&b, "\n## Database amplification\n\n")
	fmt.Fprintf(&b, "| Counter | Steady Δ | per `/due` | Burst Δ | per `/due` |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---:|---:|\n")
	if steady != nil && rep.Phases["burst"] != nil {
		burst := rep.Phases["burst"]
		writeDBRow(&b, "xact_commit", steady.DB.XactCommit, steady.DB.XactsPerDue, burst.DB.XactCommit, burst.DB.XactsPerDue)
		writeDBRow(&b, "tup_returned", steady.DB.TupReturned, steady.DB.RowsPerDue, burst.DB.TupReturned, burst.DB.RowsPerDue)
		writeDBRow(&b, "tup_fetched", steady.DB.TupFetched, steady.DB.FetchedPerDue, burst.DB.TupFetched, burst.DB.FetchedPerDue)
		writeDBRow(&b, "tup_inserted", steady.DB.TupInserted, -1, burst.DB.TupInserted, -1)
		writeDBRow(&b, "tup_updated", steady.DB.TupUpdated, -1, burst.DB.TupUpdated, -1)
		writeDBRow(&b, "blks_read", steady.DB.BlksRead, -1, burst.DB.BlksRead, -1)
		writeDBRow(&b, "blks_hit", steady.DB.BlksHit, -1, burst.DB.BlksHit, -1)
	}

	fmt.Fprintf(&b, "\n## Pre-registered thresholds\n\n")
	fmt.Fprintf(&b, "| Id | Scenario | Threshold | Observed | Result |\n")
	fmt.Fprintf(&b, "|---|---|---|---|---|\n")
	for _, t := range rep.Thresholds {
		result := "PASS"
		if !t.Pass {
			result = "FAIL"
		}
		if !t.Gated {
			result = "INFO"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | **%s** |\n", t.ID, t.Scenario, t.Threshold, t.Observed, result)
	}

	var notes []string
	if steady != nil && steady.Metrics.FleetEvalAttribution == "mismatch" {
		notes = append(notes, "steady fleet-eval attribution mismatch (phase report failed): "+
			steady.Metrics.FleetEvalAttributionNote)
	}
	for _, phase := range []string{"warmup", "steady", "burst"} {
		if p := rep.Phases[phase]; p != nil {
			if p.Invalid {
				notes = append(notes, fmt.Sprintf("%s phase invalid: %s", phase, p.InvalidNote))
			}
			for _, rec := range []*loadStats{p.Due, p.Params, p.Health} {
				if rec == nil {
					continue
				}
				for _, sample := range rec.ErrorSamples {
					notes = append(notes, fmt.Sprintf("%s error: %s", phase, sample))
				}
			}
		}
	}
	notes = append(notes, rep.Notes...)
	if len(notes) > 0 {
		fmt.Fprintf(&b, "\n## Notes\n\n")
		for _, note := range notes {
			fmt.Fprintf(&b, "- %s\n", note)
		}
	}
	fmt.Fprintf(&b, "\n_Measurement only: the harness seeds and removes its own fixture rows; it never mutates the control plane._\n")
	return b.String()
}

// writeSlowSamples lists the slowest requests by start offset so a periodic
// tail (cache rebuild, metrics scrape) is distinguishable from an IO stall.
func writeSlowSamples(b *strings.Builder, labeled map[string]*loadStats) {
	type row struct {
		phase  string
		sample slowSample
	}
	var rows []row
	for label, st := range labeled {
		if st == nil {
			continue
		}
		for _, s := range st.Slow {
			rows = append(rows, row{phase: label, sample: s})
		}
	}
	if len(rows) == 0 {
		return
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].sample.LatMs > rows[j].sample.LatMs })
	if len(rows) > 15 {
		rows = rows[:15]
	}
	fmt.Fprintf(b, "\n### Slow requests (>= %.0f ms, slowest 15)\n\n", float64(slowRequestThreshold)/float64(time.Millisecond))
	fmt.Fprintf(b, "| Phase | Start offset | Latency |\n|---|---:|---:|\n")
	for _, r := range rows {
		fmt.Fprintf(b, "| %s | %.1f s | %.0f ms |\n", r.phase, r.sample.AtMs/1000, r.sample.LatMs)
	}
}

func writeLatencyRow(b *strings.Builder, label string, st *loadStats) {
	if st == nil {
		fmt.Fprintf(b, "| %s | 0 | 0 | 0.00 | — | — | — | — |\n", label)
		return
	}
	fmt.Fprintf(b, "| %s | %d | %d | %.2f | %.1f ms | %.1f ms | %.1f ms | %.1f ms |\n",
		label, st.Count, st.Errors, st.RPS, st.P50Ms, st.P95Ms, st.P99Ms, st.MaxMs)
}

func writeDBRow(b *strings.Builder, name string, steady int64, steadyPerDue float64, burst int64, burstPerDue float64) {
	fmt.Fprintf(b, "| %s | %d | %s | %d | %s |\n", name, steady, ratioCell(steadyPerDue), burst, ratioCell(burstPerDue))
}

// ratioCell renders a per-request ratio, or an em dash when not applicable.
func ratioCell(v float64) string {
	if v < 0 {
		return "—"
	}
	return fmt.Sprintf("%.1f", v)
}

// perParamsCell renders the /parameters ratio, or an em dash when the phase
// had no /parameters traffic.
func perParamsCell(m metricsDelta) string {
	if m.ParamsRequests <= 0 {
		return "—"
	}
	return fmt.Sprintf("%.2f", m.FleetEvalsPerParams)
}

func mib(v int64) float64 {
	return float64(v) / (1 << 20)
}
