package main

// fleetload is the load harness for the fleet-scale /due evidence gate.
//
// It seeds a deterministic prefixed fixture straight into the lab Postgres,
// drives /due and /hosts/{id}/parameters at the pre-registered rates, bursts the
// whole fleet while probing /healthz, samples Engine metrics and Postgres
// counters around every phase, and writes a JSON + Markdown report. Fixture
// rows are removed on exit unless -keep is set.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type config struct {
	dsn              string
	engine           string
	key              string
	hosts            int
	releases         int
	dueRate          float64
	dueConcurrency   int
	paramsRate       float64
	duration         time.Duration
	burst            int
	burstConcurrency int
	burstWindow      time.Duration
	warmup           time.Duration
	prefix           string
	keep             bool
	allowDirty       bool
	jsonPath         string
	markdownPath     string
	evidenceName     string
}

var prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fleetload: %v\n", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "fleetload: %v\n", err)
		os.Exit(1)
	}
}

func parseConfig(args []string, getenv func(string) string) (config, error) {
	var c config
	fs := flag.NewFlagSet("fleetload", flag.ContinueOnError)
	fs.StringVar(&c.dsn, "dsn", getenv("DATABASE_URL"), "Postgres DSN (default: $DATABASE_URL)")
	fs.StringVar(&c.engine, "engine", "http://127.0.0.1:18080", "Engine base URL")
	keyDefault := strings.TrimSpace(getenv("ENGINE_API_KEY"))
	if keyDefault == "" {
		keyDefault = "dev-key"
	}
	fs.StringVar(&c.key, "key", keyDefault, "Engine API key (default: $ENGINE_API_KEY or dev-key)")
	fs.IntVar(&c.hosts, "hosts", 800, "fixture host count")
	fs.IntVar(&c.releases, "releases", 1,
		"open fixture releases (1 = the recorded single-release baseline; N>1 adds disjoint cohort releases)")
	fs.Float64Var(&c.dueRate, "due-rate", 27, "steady /due requests per second")
	fs.IntVar(&c.dueConcurrency, "due-concurrency", 32, "concurrent /due workers")
	fs.Float64Var(&c.paramsRate, "params-rate", 0.33, "/hosts/{id}/parameters requests per second")
	fs.DurationVar(&c.duration, "duration", 120*time.Second, "steady load duration")
	fs.IntVar(&c.burst, "burst", 800, "burst /due request count")
	fs.IntVar(&c.burstConcurrency, "burst-concurrency", 0, "concurrent burst workers (default: -burst, the thundering herd)")
	fs.DurationVar(&c.burstWindow, "burst-window", 2*time.Second, "burst issue window")
	fs.DurationVar(&c.warmup, "warmup", 60*time.Second, "warm-up budget before measuring (covers a cold fleet-cache build; 0 = no time cap)")
	fs.StringVar(&c.prefix, "prefix", "lt", "fixture host/entry id prefix")
	fs.BoolVar(&c.keep, "keep", false, "keep fixture rows after the run")
	fs.BoolVar(&c.allowDirty, "allow-dirty", false,
		"allow non-fixture hosts, open releases and active catalog entries (they are scanned by every /due and recorded in the report)")
	fs.StringVar(&c.jsonPath, "json", "", "JSON report output path")
	fs.StringVar(&c.markdownPath, "markdown", "", "Markdown report output path")
	fs.StringVar(&c.evidenceName, "evidence-name", "",
		"evidence basename; expands to loadtest-evidence/<name>.{md,json} unless -json/-markdown is set")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	c.dsn = strings.TrimSpace(c.dsn)
	c.engine = strings.TrimRight(strings.TrimSpace(c.engine), "/")
	c.prefix = strings.TrimSpace(c.prefix)
	c.evidenceName = strings.TrimSpace(c.evidenceName)
	if c.evidenceName != "" {
		if c.markdownPath == "" {
			c.markdownPath = filepath.Join("loadtest-evidence", c.evidenceName+".md")
		}
		if c.jsonPath == "" {
			c.jsonPath = filepath.Join("loadtest-evidence", c.evidenceName+".json")
		}
	}

	if c.dsn == "" {
		return config{}, fmt.Errorf("-dsn or DATABASE_URL is required")
	}
	u, err := url.Parse(c.engine)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return config{}, fmt.Errorf("-engine %q is not an http(s) base URL", c.engine)
	}
	if c.hosts <= 0 {
		return config{}, fmt.Errorf("-hosts must be > 0")
	}
	if c.releases <= 0 || c.releases > fixtureMaxReleases {
		return config{}, fmt.Errorf("-releases must be between 1 and %d", fixtureMaxReleases)
	}
	if c.dueRate <= 0 {
		return config{}, fmt.Errorf("-due-rate must be > 0")
	}
	if c.dueConcurrency <= 0 {
		return config{}, fmt.Errorf("-due-concurrency must be > 0")
	}
	if c.paramsRate < 0 {
		return config{}, fmt.Errorf("-params-rate must be >= 0")
	}
	if c.duration <= 0 {
		return config{}, fmt.Errorf("-duration must be > 0")
	}
	if c.burst <= 0 {
		return config{}, fmt.Errorf("-burst must be > 0")
	}
	if c.burstConcurrency <= 0 {
		// Default to one worker per request: the burst models the whole fleet
		// ticking at once, so a 32-worker client cap would understate it.
		c.burstConcurrency = c.burst
	}
	if c.burstWindow <= 0 {
		return config{}, fmt.Errorf("-burst-window must be > 0")
	}
	if c.warmup < 0 {
		return config{}, fmt.Errorf("-warmup must be >= 0")
	}
	if !prefixPattern.MatchString(c.prefix) {
		return config{}, fmt.Errorf("-prefix %q must match %s (LIKE metacharacters are rejected)", c.prefix, prefixPattern)
	}
	if strings.TrimSpace(c.key) == "" {
		return config{}, fmt.Errorf("-key must not be empty")
	}
	return c, nil
}

// run executes one measured run. Setup, seeding, sampling and cleanup errors
// are fatal; request errors during a measured phase are data and are reported.
func run(ctx context.Context, c config, stdout io.Writer) (err error) {
	started := time.Now().UTC()
	pool, err := pgxpool.New(ctx, c.dsn)
	if err != nil {
		return fmt.Errorf("connect postgres: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping postgres: %w", err)
	}

	if !c.keep {
		defer func() {
			progressf("removing fixture rows for prefix %q", c.prefix)
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
			defer cancel()
			if cleanupErr := cleanupFixtures(cleanupCtx, pool, c.prefix); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("cleanup fixtures: %w", cleanupErr))
			}
		}()
	}

	set, err := buildFixtureSet(c.prefix, c.hosts, c.releases, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := seedFixtures(ctx, pool, set); err != nil {
		return fmt.Errorf("seed fixtures: %w", err)
	}

	counts, err := countControlPlane(ctx, pool, c.prefix)
	if err != nil {
		return err
	}
	if !c.allowDirty {
		if dirty := dirtyControlPlane(counts); dirty != "" {
			return fmt.Errorf("control plane is dirty: %s; every /due evaluates the whole host table and every open release, "+
				"so foreign rows would mix into the measurement; run scripts/lab-seed.ps1 -Reset or pass -allow-dirty", dirty)
		}
	}
	progressf("seeded %d fixture hosts; rm.host total %d (%d non-prefixed), %d active catalog entries (%d non-fixture), "+
		"%d open releases (%d non-fixture)",
		c.hosts, counts.TotalHosts, counts.ForeignHosts, counts.CatalogEntries, counts.ForeignEntries,
		counts.OpenReleases, counts.ForeignReleases)

	api := newAPIClient(c.engine, c.key)
	if err := api.healthz(ctx); err != nil {
		return fmt.Errorf("engine %s is not healthy: %w", c.engine, err)
	}
	if err := requireEngineMetrics(ctx, api); err != nil {
		return err
	}
	hostIDs := make([]string, 0, c.hosts)
	for i := 1; i <= c.hosts; i++ {
		hostIDs = append(hostIDs, hostID(c.prefix, i))
	}
	if err := settleFleetCache(ctx, api, hostIDs); err != nil {
		return err
	}
	rep := &report{
		StartedAt:       started,
		Engine:          c.engine,
		TotalHosts:      counts.TotalHosts,
		ForeignHosts:    counts.ForeignHosts,
		CatalogEntries:  counts.CatalogEntries,
		ForeignEntries:  counts.ForeignEntries,
		OpenReleases:    counts.OpenReleases,
		ForeignReleases: counts.ForeignReleases,
		AllowDirty:      c.allowDirty,
		Config: reportConfig{
			Hosts:              c.hosts,
			Releases:           c.releases,
			DueRate:            c.dueRate,
			DueConcurrency:     c.dueConcurrency,
			ParamsRate:         c.paramsRate,
			DurationSeconds:    c.duration.Seconds(),
			Burst:              c.burst,
			BurstConcurrency:   c.burstConcurrency,
			BurstWindowSeconds: c.burstWindow.Seconds(),
			WarmupSeconds:      c.warmup.Seconds(),
			Prefix:             c.prefix,
			Keep:               c.keep,
		},
		Fixtures: fixtureReport{
			Hosts:         c.hosts,
			Releases:      len(set.Releases),
			ReleaseIDs:    releaseIDsOf(set),
			DueHosts:      set.DueHosts,
			AlignedHosts:  set.AlignedHosts,
			LowAgentHosts: set.LowAgentHosts,
			Observations:  set.Observations,
			JournalRows:   set.JournalRows,
			Pack:          fixtureProviderRef(),
			ReleaseID:     set.Releases[0].ID,
			Entries:       fixtureEntryIDs(c.prefix, c.releases),
		},
		Phases: map[string]*phaseReport{},
	}

	// Warm-up validates the fixture wiring against per-tier /due invariants and
	// removes the cold-cache bias from S1: every fixture host is hit once, so a
	// run that cannot warm at least 80% of the fleet fails before measuring.
	warmBefore, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	warmDue, warmParams, warmed, warmDuration, err := runWarmup(ctx, api, c.prefix, c.releases, set.Hosts, c.warmup)
	if err != nil {
		return err
	}
	if err := checkWarmupCoverage(warmed, len(hostIDs)); err != nil {
		return err
	}
	warmAfter, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	rep.Phases["warmup"] = buildPhaseReport(warmBefore, warmAfter, warmDue, warmParams, nil, warmDuration, nil)
	rep.Warmup = warmupReport{
		Hosts:       warmed,
		Targets:     len(hostIDs),
		CoveragePct: 100 * float64(warmed) / float64(len(hostIDs)),
		ParamsHosts: len(paramsHosts(hostIDs)),
	}
	if err := requireFleetCounterProgress(rep.Phases["warmup"]); err != nil {
		return err
	}
	progressf("warm-up: %d/%d hosts (%.1f%%), %d /due + %d /parameters requests in %.1fs",
		warmed, len(hostIDs), rep.Warmup.CoveragePct, warmDue.total(), warmParams.total(), warmDuration.Seconds())

	// Steady load: S1 /due and S2 /parameters run concurrently.
	steadyBefore, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	sampler := startMetricsSampler(ctx, api, time.Second)
	dueRec := newRecorder()
	paramsRec := newRecorder()
	var wg sync.WaitGroup
	var dueErr, paramsErr error
	steadyStart := time.Now()
	wg.Add(2)
	go func() {
		defer wg.Done()
		dueErr = runDueLoad(ctx, api, hostIDs, c.dueRate, c.dueConcurrency, c.duration, dueRec)
	}()
	go func() {
		defer wg.Done()
		paramsErr = runParamsLoad(ctx, api, hostIDs, c.paramsRate, c.duration, paramsRec)
	}()
	wg.Wait()
	steadyDuration := time.Since(steadyStart)
	samples, samplerErrs := sampler.stop()
	if dueErr != nil {
		return dueErr
	}
	if paramsErr != nil {
		return paramsErr
	}
	if len(samples) == 0 {
		return fmt.Errorf("metrics sampler collected no samples during steady load: %s", strings.Join(samplerErrs, "; "))
	}
	steadyAfter, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	rep.Phases["steady"] = buildPhaseReport(steadyBefore, steadyAfter, dueRec, paramsRec, nil, steadyDuration, samples)
	rep.Notes = append(rep.Notes, samplerErrs...)
	progressf("steady: %d /due + %d /parameters requests in %.1fs (%d metrics samples)",
		dueRec.total(), paramsRec.total(), steadyDuration.Seconds(), len(samples))

	// Burst: the whole fleet in one window while /healthz is probed.
	burstBefore, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	burstDue, burstHealth, burstDuration, err := runBurst(ctx, api, hostIDs, c.burst, c.burstWindow, c.burstConcurrency)
	if err != nil {
		return err
	}
	burstAfter, err := takeSample(ctx, api, pool)
	if err != nil {
		return err
	}
	rep.Phases["burst"] = buildPhaseReport(burstBefore, burstAfter, burstDue, nil, burstHealth, burstDuration, nil)
	progressf("burst: %d /due in %.1fs; %d /healthz probes", burstDue.total(), burstDuration.Seconds(), burstHealth.total())

	rep.FinishedAt = time.Now().UTC()
	rep.Thresholds = evaluateThresholds(rep)
	if c.keep {
		rep.Notes = append(rep.Notes, "fixture rows kept (-keep): hosts "+hostIDPattern(c.prefix)+
			", entries "+strings.Join(fixtureEntryIDs(c.prefix, c.releases), ", ")+
			", releases "+strings.Join(releaseIDsOf(set), ", ")+", pack "+fixtureProviderRef())
	}
	if counts.ForeignHosts > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("rm.host contains %d non-prefixed hosts (total %d); "+
			"fleet evaluation scans them too (-allow-dirty)", counts.ForeignHosts, counts.TotalHosts))
	}
	if counts.ForeignReleases > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("rm.release contains %d non-fixture open releases (total %d); "+
			"every /due evaluates them too (-allow-dirty)", counts.ForeignReleases, counts.OpenReleases))
	}
	if counts.ForeignEntries > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("rm.catalog_entry contains %d non-fixture active entries (total %d); "+
			"every /due evaluates them too (-allow-dirty)", counts.ForeignEntries, counts.CatalogEntries))
	}
	// Evidence is written before any failure is returned: a failed gate must
	// leave the numbers on disk for the decision record.
	if err := writeReport(rep, c.jsonPath, c.markdownPath, stdout); err != nil {
		return err
	}
	if invalid := rep.invalidPhases(); len(invalid) > 0 {
		return fmt.Errorf("phases invalid (Engine or Postgres restarted mid-phase): %s", strings.Join(invalid, "; "))
	}
	if failed := gatedThresholdFailures(rep.Thresholds); len(failed) > 0 {
		return fmt.Errorf("pre-registered thresholds failed: %s", strings.Join(failed, ","))
	}
	return nil
}

// dirtyControlPlane names every foreign row class that would contaminate the
// measurement: hosts, open releases and active catalog entries all multiply the
// per-request fleet evaluation.
func dirtyControlPlane(counts controlPlaneCounts) string {
	var dirty []string
	if counts.ForeignHosts > 0 {
		dirty = append(dirty, fmt.Sprintf("%d non-prefixed hosts (total %d)", counts.ForeignHosts, counts.TotalHosts))
	}
	if counts.ForeignReleases > 0 {
		dirty = append(dirty, fmt.Sprintf("%d non-fixture open releases (total %d)", counts.ForeignReleases, counts.OpenReleases))
	}
	if counts.ForeignEntries > 0 {
		dirty = append(dirty, fmt.Sprintf("%d non-fixture active catalog entries (total %d)", counts.ForeignEntries, counts.CatalogEntries))
	}
	return strings.Join(dirty, "; ")
}

// cleanupFixtures removes every fixture row owned by the prefix. It owns the
// whole deterministic id set (up to fixtureMaxReleases), so leftovers from a
// crashed or -keep run with more releases are removed too.
func cleanupFixtures(ctx context.Context, pool *pgxpool.Pool, prefix string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin cleanup transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := deleteFixtureRows(ctx, tx, prefix,
		fixtureReleaseIDs(fixtureMaxReleases), fixturePackID,
		fixtureEntryIDs(prefix, fixtureMaxReleases)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// apiClient is a minimal authenticated Engine client.
type apiClient struct {
	base string
	key  string
	http *http.Client
}

func newAPIClient(base, key string) *apiClient {
	return &apiClient{
		base: strings.TrimRight(base, "/"),
		key:  key,
		http: &http.Client{
			Timeout: 120 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 256,
				IdleConnTimeout:     90 * time.Second,
				DisableCompression:  true,
			},
		},
	}
}

func (a *apiClient) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, truncate(string(body), 300))
	}
	return body, nil
}

type dueIneligible struct {
	EntryID string `json:"entryId"`
	Reason  string `json:"reason"`
}

// dueCheck is the decoded subset of a /due response the harness validates.
type dueCheck struct {
	PlanEntryIDs           []string
	Ineligible             []dueIneligible
	CollectionRequirements int
	ProbePlanRequests      int
}

func (a *apiClient) due(ctx context.Context, id string) (dueCheck, error) {
	body, err := a.get(ctx, "/api/rm/v1/hosts/"+url.PathEscape(id)+"/due")
	if err != nil {
		return dueCheck{}, err
	}
	return validateDueBody(body)
}

func (a *apiClient) params(ctx context.Context, id string) error {
	body, err := a.get(ctx, "/api/rm/v1/hosts/"+url.PathEscape(id)+"/parameters")
	if err != nil {
		return err
	}
	return validateParamsBody(body)
}

func (a *apiClient) healthz(ctx context.Context) error {
	if _, err := a.get(ctx, "/healthz"); err != nil {
		return err
	}
	return nil
}

// metrics fetches and parses the Engine Prometheus text surface.
func (a *apiClient) metrics(ctx context.Context) (map[string]int64, error) {
	body, err := a.get(ctx, "/metrics")
	if err != nil {
		return nil, err
	}
	return parsePrometheusText(string(body))
}

// validateDueBody enforces the /due response invariants the harness relies on.
func validateDueBody(body []byte) (dueCheck, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return dueCheck{}, fmt.Errorf("decode /due: %w", err)
	}
	for _, key := range []string{"plan", "ineligible", "supplyLockDigest", "vocabularyVersion"} {
		if _, ok := doc[key]; !ok {
			return dueCheck{}, fmt.Errorf("/due response missing %q", key)
		}
	}
	var plan []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(doc["plan"], &plan); err != nil {
		return dueCheck{}, fmt.Errorf("/due plan is not an array: %w", err)
	}
	var ineligible []dueIneligible
	if err := json.Unmarshal(doc["ineligible"], &ineligible); err != nil {
		return dueCheck{}, fmt.Errorf("/due ineligible is not an array: %w", err)
	}
	var vocabulary string
	if err := json.Unmarshal(doc["vocabularyVersion"], &vocabulary); err != nil || strings.TrimSpace(vocabulary) == "" {
		return dueCheck{}, fmt.Errorf("/due vocabularyVersion is missing")
	}
	var digest *string
	if err := json.Unmarshal(doc["supplyLockDigest"], &digest); err != nil {
		return dueCheck{}, fmt.Errorf("/due supplyLockDigest is not a string or null: %w", err)
	}
	check := dueCheck{Ineligible: ineligible}
	for _, step := range plan {
		check.PlanEntryIDs = append(check.PlanEntryIDs, step.ID)
	}
	if raw, ok := doc["collection"]; ok && !isJSONNull(raw) {
		var collection struct {
			Requirements []json.RawMessage `json:"requirements"`
		}
		if err := json.Unmarshal(raw, &collection); err != nil {
			return dueCheck{}, fmt.Errorf("/due collection is not an object: %w", err)
		}
		check.CollectionRequirements = len(collection.Requirements)
	}
	if raw, ok := doc["probePlan"]; ok && !isJSONNull(raw) {
		var probePlan struct {
			Requests []json.RawMessage `json:"requests"`
		}
		if err := json.Unmarshal(raw, &probePlan); err != nil {
			return dueCheck{}, fmt.Errorf("/due probePlan is not an object: %w", err)
		}
		check.ProbePlanRequests = len(probePlan.Requests)
	}
	return check, nil
}

// fixtureInvariants asserts the per-tier /due outcome the seeded fixture must
// produce. It is the fail-closed replacement for the old "collection present"
// check, which was vacuous because the Engine always emits the collection
// object.
type fixtureInvariants struct {
	entries     map[string]struct{}
	agentFloors map[string]struct{}
}

func newFixtureInvariants(prefix string, releases int) fixtureInvariants {
	inv := fixtureInvariants{
		entries:     map[string]struct{}{},
		agentFloors: map[string]struct{}{},
	}
	for _, id := range fixtureEntryIDs(prefix, releases) {
		inv.entries[id] = struct{}{}
	}
	inv.agentFloors[prefix+".agent.floor"] = struct{}{}
	for index := 1; index < releases; index++ {
		inv.agentFloors[fixtureCohortEntryIDs(prefix, index)[1]] = struct{}{}
	}
	return inv
}

// check validates one /due response against the host's fixture tier.
func (inv fixtureInvariants) check(host fixtureHost, check dueCheck) error {
	switch host.Tier {
	case hostTierDue:
		// Below the counter/app/SQL/OS thresholds: at least one step must be
		// offered (collection-blocked entries reduce the count but never to 0).
		if len(check.PlanEntryIDs) == 0 {
			return fmt.Errorf("due-tier host returned an empty plan")
		}
	case hostTierAligned:
		// Already at every threshold: nothing to do and nothing fenced.
		if len(check.PlanEntryIDs) != 0 {
			return fmt.Errorf("aligned host returned plan steps %s, want none", strings.Join(check.PlanEntryIDs, ","))
		}
		for _, inel := range check.Ineligible {
			if _, ok := inv.entries[inel.EntryID]; ok {
				return fmt.Errorf("aligned host has fixture entry %s ineligible: %s", inel.EntryID, inel.Reason)
			}
		}
	case hostTierLowAgent:
		// Below the agent floor: the fence entry must be visible with a reason.
		found := false
		for _, inel := range check.Ineligible {
			if _, ok := inv.agentFloors[inel.EntryID]; ok {
				found = true
				break
			}
			if strings.Contains(strings.ToLower(inel.Reason), "agent") {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("below-floor host has no ineligible agent-floor entry (%+v)", check.Ineligible)
		}
	}
	if (check.CollectionRequirements > 0) != (check.ProbePlanRequests > 0) {
		return fmt.Errorf("collection requirements %d and probePlan requests %d disagree",
			check.CollectionRequirements, check.ProbePlanRequests)
	}
	return nil
}

func validateParamsBody(body []byte) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode /parameters: %w", err)
	}
	raw, ok := doc["parameters"]
	if !ok {
		return fmt.Errorf("/parameters response missing \"parameters\"")
	}
	var params []json.RawMessage
	if err := json.Unmarshal(raw, &params); err != nil {
		return fmt.Errorf("/parameters parameters is not an array: %w", err)
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null"
}

// settleFleetCache waits for the Engine's fleet snapshot cache (C6b) to
// publish a post-seed rebuild. The harness seeds directly into Postgres, so no
// control-plane mutation invalidates the cache: without this step the first
// warm-up /due calls can legitimately be served from the pre-seed snapshot (an
// empty fleet) and fail the tier invariants. The trigger response itself may be
// the stale snapshot; the recompute counter is the authoritative signal.
func settleFleetCache(ctx context.Context, api *apiClient, hostIDs []string) error {
	if len(hostIDs) == 0 {
		return nil
	}
	before, err := api.metrics(ctx)
	if err != nil {
		return fmt.Errorf("read /metrics before the fleet cache settle: %w", err)
	}
	beforeRecomputes, cacheObservable := before["relando_engine_fleet_cache_recomputes_total"]
	if !cacheObservable {
		// No cache series: the cache is disabled or not observable, so the
		// trigger below already evaluates fresh state and there is nothing to
		// settle.
		_, err := api.due(ctx, hostIDs[0])
		return err
	}
	if _, err := api.due(ctx, hostIDs[0]); err != nil {
		return fmt.Errorf("trigger the fleet cache rebuild: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		after, err := api.metrics(ctx)
		if err == nil {
			if recomputes := after["relando_engine_fleet_cache_recomputes_total"]; recomputes > beforeRecomputes {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("fleet cache did not publish a rebuild within 5s after seeding")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// requireEngineMetrics fails closed when the Engine does not expose the
// runtime gauges this harness measures (typically an older lab image built
// before the L1 observability surface landed). Counters are created lazily on
// their first increment, so they are verified after warm-up instead.
func requireEngineMetrics(ctx context.Context, api *apiClient) error {
	metrics, err := api.metrics(ctx)
	if err != nil {
		return fmt.Errorf("read /metrics: %w", err)
	}
	required := []string{
		"relando_engine_go_goroutines",
		"relando_engine_go_heap_alloc_bytes",
		"relando_engine_go_heap_sys_bytes",
		"relando_engine_go_sys_bytes",
		"relando_engine_go_gc_cycles_total",
	}
	var missing []string
	for _, name := range required {
		if _, ok := metrics[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("engine %s does not expose %s; rebuild the lab (scripts/lab-up.ps1 -Build) so the L1 observability surface is present",
			api.base, strings.Join(missing, ", "))
	}
	return nil
}

// requireFleetCounterProgress fails closed when warm-up /due traffic did not
// move the fleet-evaluation counters: without them the O(fleet) evidence would
// be silently zero.
func requireFleetCounterProgress(warm *phaseReport) error {
	if warm == nil || warm.Due == nil || warm.Due.Count == 0 {
		return fmt.Errorf("warm-up recorded no /due requests")
	}
	if warm.Metrics.DueRequests <= 0 {
		return fmt.Errorf("warm-up /due requests did not increment relando_engine_due_requests_total")
	}
	if warm.Metrics.FleetEvals <= 0 || warm.Metrics.FleetEvalHosts <= 0 {
		return fmt.Errorf("warm-up /due requests did not increment the fleet-evaluation counters " +
			"(relando_engine_fleet_evals_total / relando_engine_fleet_eval_hosts_total)")
	}
	return nil
}

// warmupConcurrency bounds concurrent warm-up /due requests so a full-fleet
// warm-up fits the default budget. Warm-up is unpaced by design: it exists to
// populate caches and prove the fixture wiring, not to measure throughput.
const warmupConcurrency = 16

// paramsHosts is the Diagnosis pool used by S2: the first five fixture hosts.
// Warm-up primes exactly this pool so S2 never pays a cold read.
func paramsHosts(hostIDs []string) []string {
	if len(hostIDs) > 5 {
		return hostIDs[:5]
	}
	return hostIDs
}

// checkWarmupCoverage requires at least 80% of the fixture hosts to be warmed
// once; a cold-cache S1 sample is not comparable with the recorded baseline.
func checkWarmupCoverage(warmed, total int) error {
	if total <= 0 {
		return fmt.Errorf("warm-up: no hosts")
	}
	if warmed*5 < total*4 {
		return fmt.Errorf("warm-up covered %d/%d hosts (%.1f%%), need >= 80%%: raise -warmup",
			warmed, total, 100*float64(warmed)/float64(total))
	}
	return nil
}

// runWarmup warms every fixture host once with /due (budget-capped by -warmup,
// 0 = no cap) and every Diagnosis host once with /parameters. Each /due
// response is validated against the host's fixture tier, so a broken fixture,
// release or supply wiring fails the run before any measurement.
func runWarmup(
	ctx context.Context,
	api *apiClient,
	prefix string,
	releases int,
	hosts []fixtureHost,
	budget time.Duration,
) (dueRec, paramsRec *recorder, warmed int, duration time.Duration, err error) {
	if len(hosts) == 0 {
		return nil, nil, 0, 0, fmt.Errorf("warm-up: no hosts")
	}
	inv := newFixtureInvariants(prefix, releases)
	dueRec = newRecorder()
	paramsRec = newRecorder()
	start := time.Now()
	var deadline time.Time
	if budget > 0 {
		deadline = start.Add(budget)
	}

	indexes := make(chan int, warmupConcurrency*2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	covered := 0
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for i := 0; i < warmupConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range indexes {
				host := hosts[idx]
				reqStart := time.Now()
				check, err := api.due(ctx, host.HostID)
				lat := time.Since(reqStart)
				if err != nil {
					dueRec.fail(lat, host.HostID+": "+err.Error())
					fail(fmt.Errorf("warm-up /due %s: %w", host.HostID, err))
					continue
				}
				dueRec.ok(lat)
				if err := inv.check(host, check); err != nil {
					fail(fmt.Errorf("warm-up /due %s: %w", host.HostID, err))
					continue
				}
				mu.Lock()
				covered++
				mu.Unlock()
			}
		}()
	}
producer:
	for i := range hosts {
		if !deadline.IsZero() && time.Now().After(deadline) {
			progressf("warm-up budget %s exhausted after %d/%d hosts", budget, i, len(hosts))
			break
		}
		select {
		case <-ctx.Done():
			break producer
		case indexes <- i:
		}
	}
	close(indexes)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, covered, time.Since(start), err
	}
	if firstErr != nil {
		return nil, nil, covered, time.Since(start), firstErr
	}

	hostIDs := make([]string, 0, len(hosts))
	for _, host := range hosts {
		hostIDs = append(hostIDs, host.HostID)
	}
	for _, id := range paramsHosts(hostIDs) {
		reqStart := time.Now()
		err := api.params(ctx, id)
		lat := time.Since(reqStart)
		if err != nil {
			paramsRec.fail(lat, id+": "+err.Error())
			return nil, nil, covered, time.Since(start), fmt.Errorf("warm-up /parameters %s: %w", id, err)
		}
		paramsRec.ok(lat)
	}
	return dueRec, paramsRec, covered, time.Since(start), nil
}

// runDueLoad drives S1: a token-paced /due stream at rate with a fixed worker
// pool, picking fixture hosts round-robin.
func runDueLoad(ctx context.Context, api *apiClient, hostIDs []string, rate float64, concurrency int, duration time.Duration, rec *recorder) error {
	interval := time.Duration(float64(time.Second) / rate)
	if interval <= 0 {
		interval = time.Microsecond
	}
	jobs := make(chan int, concurrency*2)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				id := hostIDs[idx%len(hostIDs)]
				start := time.Now()
				_, err := api.due(ctx, id)
				lat := time.Since(start)
				if err != nil {
					rec.fail(lat, id+": "+err.Error())
					continue
				}
				rec.ok(lat)
			}
		}()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	deadline := time.Now().Add(duration)
	idx := 0
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		case <-ticker.C:
			select {
			case jobs <- idx:
				idx++
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return ctx.Err()
			}
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

// runParamsLoad drives S2: the Portal Diagnosis polling rate against a
// rotating set of five hosts.
func runParamsLoad(ctx context.Context, api *apiClient, hostIDs []string, rate float64, duration time.Duration, rec *recorder) error {
	if rate <= 0 {
		return nil
	}
	pool := paramsHosts(hostIDs)
	if len(pool) == 0 {
		return fmt.Errorf("params load: no hosts")
	}
	interval := time.Duration(float64(time.Second) / rate)
	if interval <= 0 {
		interval = time.Microsecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	deadline := time.Now().Add(duration)
	idx := 0
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			id := pool[idx%len(pool)]
			idx++
			start := time.Now()
			err := api.params(ctx, id)
			lat := time.Since(start)
			if err != nil {
				rec.fail(lat, id+": "+err.Error())
				continue
			}
			rec.ok(lat)
		}
	}
	return nil
}

// runBurst drives S3: the whole fleet inside the burst window while /healthz
// is probed every 100ms.
func runBurst(ctx context.Context, api *apiClient, hostIDs []string, burst int, window time.Duration, concurrency int) (*recorder, *recorder, time.Duration, error) {
	if len(hostIDs) == 0 {
		return nil, nil, 0, fmt.Errorf("burst: no hosts")
	}
	dueRec := newRecorder()
	healthRec := newRecorder()

	// The health prober stops cooperatively: an in-flight /healthz is allowed
	// to finish so a clean shutdown is never recorded as a health error.
	healthStop := make(chan struct{})
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		probe := func() {
			start := time.Now()
			err := api.healthz(ctx)
			lat := time.Since(start)
			if err != nil {
				healthRec.fail(lat, err.Error())
				return
			}
			healthRec.ok(lat)
		}
		probe()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-healthStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				probe()
			}
		}
	}()

	jobs := make(chan int, concurrency*2)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				id := hostIDs[idx%len(hostIDs)]
				start := time.Now()
				_, err := api.due(ctx, id)
				lat := time.Since(start)
				if err != nil {
					dueRec.fail(lat, id+": "+err.Error())
					continue
				}
				dueRec.ok(lat)
			}
		}()
	}

	start := time.Now()
	interval := window / time.Duration(burst)
	var producerErr error
	if interval <= 0 {
		for idx := 0; idx < burst; idx++ {
			select {
			case <-ctx.Done():
				producerErr = ctx.Err()
			case jobs <- idx:
			}
			if producerErr != nil {
				break
			}
		}
	} else {
		ticker := time.NewTicker(interval)
		for idx := 0; idx < burst; idx++ {
			select {
			case <-ctx.Done():
				producerErr = ctx.Err()
			case <-ticker.C:
				select {
				case jobs <- idx:
				case <-ctx.Done():
					producerErr = ctx.Err()
				}
			}
			if producerErr != nil {
				break
			}
		}
		ticker.Stop()
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)
	close(healthStop)
	<-healthDone
	if producerErr != nil {
		return nil, nil, 0, producerErr
	}
	return dueRec, healthRec, elapsed, nil
}

// slowSample is one request slower than slowRequestThreshold, positioned by
// its start offset inside the phase. It lets the report show whether tail
// latency is periodic (a cache rebuild or a sampler) or random (IO stalls).
type slowSample struct {
	AtMs  float64 `json:"atMs"`
	LatMs float64 `json:"latMs"`
	Path  string  `json:"path,omitempty"`
}

const slowRequestThreshold = 100 * time.Millisecond

// recorder collects per-request latency samples and failures.
type recorder struct {
	mu           sync.Mutex
	start        time.Time
	path         string
	latencies    []time.Duration
	errors       int
	errorSamples []string
	slow         []slowSample
}

func newRecorder() *recorder { return &recorder{start: time.Now()} }

// total counts issued requests, including failures.
func (r *recorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.latencies) + r.errors
}

func (r *recorder) ok(lat time.Duration) {
	r.mu.Lock()
	r.latencies = append(r.latencies, lat)
	if lat >= slowRequestThreshold && len(r.slow) < 200 {
		r.slow = append(r.slow, slowSample{AtMs: durationMs(time.Since(r.start)), LatMs: durationMs(lat), Path: r.path})
	}
	r.mu.Unlock()
}

func (r *recorder) fail(lat time.Duration, sample string) {
	r.mu.Lock()
	r.errors++
	if len(r.errorSamples) < 5 {
		r.errorSamples = append(r.errorSamples, truncate(sample, 300))
	}
	r.mu.Unlock()
}

func (r *recorder) snapshot() ([]time.Duration, int, []string, []slowSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	lat := make([]time.Duration, len(r.latencies))
	copy(lat, r.latencies)
	return lat, r.errors, append([]string(nil), r.errorSamples...), append([]slowSample(nil), r.slow...)
}

// metricSample is one runtime resource sample taken during a phase.
type metricSample struct {
	At         time.Time
	HeapAlloc  int64
	HeapSys    int64
	Sys        int64
	Goroutines int64
	GCCycles   int64
}

type metricsSampler struct {
	cancel  context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	samples []metricSample
	errs    []string
}

func startMetricsSampler(parent context.Context, api *apiClient, interval time.Duration) *metricsSampler {
	ctx, cancel := context.WithCancel(parent)
	s := &metricsSampler{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m, err := api.metrics(ctx)
				s.mu.Lock()
				if err != nil {
					if len(s.errs) < 5 {
						s.errs = append(s.errs, "metrics sample: "+err.Error())
					}
				} else {
					s.samples = append(s.samples, metricSample{
						At:         time.Now().UTC(),
						HeapAlloc:  m["relando_engine_go_heap_alloc_bytes"],
						HeapSys:    m["relando_engine_go_heap_sys_bytes"],
						Sys:        m["relando_engine_go_sys_bytes"],
						Goroutines: m["relando_engine_go_goroutines"],
						GCCycles:   m["relando_engine_go_gc_cycles_total"],
					})
				}
				s.mu.Unlock()
			}
		}
	}()
	return s
}

func (s *metricsSampler) stop() ([]metricSample, []string) {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]metricSample(nil), s.samples...), append([]string(nil), s.errs...)
}

// phaseSample is one /metrics + pg_stat_database snapshot.
type phaseSample struct {
	Metrics map[string]int64
	DB      dbCounters
}

func takeSample(ctx context.Context, api *apiClient, pool *pgxpool.Pool) (phaseSample, error) {
	metrics, err := api.metrics(ctx)
	if err != nil {
		return phaseSample{}, fmt.Errorf("sample /metrics: %w", err)
	}
	db, err := readDBCounters(ctx, pool)
	if err != nil {
		return phaseSample{}, fmt.Errorf("sample pg_stat_database: %w", err)
	}
	return phaseSample{Metrics: metrics, DB: db}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// progressf writes phase progress to stderr; the report goes to stdout/files.
func progressf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "fleetload: "+format+"\n", args...)
}
