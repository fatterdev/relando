package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func TestHostIDFormatting(t *testing.T) {
	if got := hostID("lt", 1); got != "lt-0001" {
		t.Fatalf("hostID(1) = %q, want lt-0001", got)
	}
	if got := hostID("lt", 800); got != "lt-0800" {
		t.Fatalf("hostID(800) = %q, want lt-0800", got)
	}
	if got := hostIDPattern("lt"); got != "lt-%" {
		t.Fatalf("hostIDPattern = %q, want lt-%%", got)
	}
}

func TestBuildFixtureSetShape(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	set, err := buildFixtureSet("lt", 800, 1, now)
	if err != nil {
		t.Fatalf("buildFixtureSet: %v", err)
	}
	if len(set.Hosts) != 800 {
		t.Fatalf("hosts = %d, want 800", len(set.Hosts))
	}
	if set.Hosts[0].HostID != "lt-0001" || set.Hosts[799].HostID != "lt-0800" {
		t.Fatalf("host ids = %q..%q, want lt-0001..lt-0800", set.Hosts[0].HostID, set.Hosts[799].HostID)
	}
	if set.DueHosts != 600 || set.AlignedHosts != 160 || set.LowAgentHosts != 40 {
		t.Fatalf("tiers = %d/%d/%d, want 600/160/40", set.DueHosts, set.AlignedHosts, set.LowAgentHosts)
	}
	for i, host := range set.Hosts {
		if want := hostTier(i + 1); host.Tier != want {
			t.Fatalf("host %s tier = %d, want %d", host.HostID, host.Tier, want)
		}
	}
	if set.Observations != 800*6 {
		t.Fatalf("observations = %d, want %d", set.Observations, 800*6)
	}
	if set.JournalRows != 240 {
		t.Fatalf("journal rows = %d, want 240", set.JournalRows)
	}
	if len(set.Entries) != 6 {
		t.Fatalf("catalog entries = %d, want 6", len(set.Entries))
	}
	if got := set.Releases[0].Label; got != "lt-fleet-load" {
		t.Fatalf("R=1 release label = %q, want lt-fleet-load (byte-compatible baseline)", got)
	}

	providerRef := fixtureProviderRef()
	if providerRef != "ext.load.probes@1" {
		t.Fatalf("provider ref = %q, want ext.load.probes@1", providerRef)
	}

	var stale, errored, lowAgent int
	for i, host := range set.Hosts {
		index := i + 1
		var state struct {
			Dimensions        map[string]any `json:"dimensions"`
			Platform          string         `json:"platform"`
			ProbeAPI          int            `json:"probeApi"`
			VocabularyVersion string         `json:"vocabularyVersion"`
			Endpoints         []struct {
				EndpointID string `json:"endpointId"`
				Kind       string `json:"kind"`
			} `json:"endpoints"`
		}
		if err := json.Unmarshal(host.StateDoc, &state); err != nil {
			t.Fatalf("host %s state: %v", host.HostID, err)
		}
		if state.Platform != "windows" || state.ProbeAPI != supply.ProbeAPI {
			t.Fatalf("host %s platform/probeApi = %q/%d", host.HostID, state.Platform, state.ProbeAPI)
		}
		if state.VocabularyVersion != matcher.VocabularyVersion {
			t.Fatalf("host %s vocabulary = %q", host.HostID, state.VocabularyVersion)
		}
		if len(state.Endpoints) != 1 || state.Endpoints[0].EndpointID != fixtureEndpointID || state.Endpoints[0].Kind != "sqlserver" {
			t.Fatalf("host %s endpoints = %+v", host.HostID, state.Endpoints)
		}
		if state.Dimensions["agent"] == "8.60" {
			lowAgent++
		}
		if len(host.Observations) != 6 {
			t.Fatalf("host %s observations = %d, want 6", host.HostID, len(host.Observations))
		}
		for _, obs := range host.Observations {
			if obs.ProviderRef != providerRef || obs.ProviderContentHash != set.PackContentHash {
				t.Fatalf("host %s observation %s provider = %q/%q", host.HostID, obs.ParameterID, obs.ProviderRef, obs.ProviderContentHash)
			}
		}
		counter := host.Observations[0]
		if counter.ParameterID != "app.config.counter" {
			t.Fatalf("host %s first observation = %s", host.HostID, counter.ParameterID)
		}
		if index%10 == 0 && !counter.ObservedAt.Equal(now.Add(-2*time.Hour)) {
			t.Fatalf("host %s counter observedAt = %s, want stale", host.HostID, counter.ObservedAt)
		}
		if index%10 == 0 {
			stale++
		}
		if counter.Status == supply.StatusError {
			if counter.ErrorCode != "probe-failed" || len(counter.ValueJSON) != 0 {
				t.Fatalf("host %s error observation = %+v", host.HostID, counter)
			}
			errored++
		}
		if index%10 < 3 && len(host.Applied) != 1 {
			t.Fatalf("host %s applied rows = %d, want 1", host.HostID, len(host.Applied))
		}
	}
	if lowAgent != 40 {
		t.Fatalf("low-agent hosts = %d, want 40", lowAgent)
	}
	if stale != 80 {
		t.Fatalf("stale counters = %d, want 80", stale)
	}
	if errored != 16 {
		t.Fatalf("error counters = %d, want 16", errored)
	}
}

func TestBuildCatalogFixtures(t *testing.T) {
	entries := buildCatalogFixtures("lt", 1)
	wantIDs := []string{
		"lt.app.counter", "lt.app.line", "lt.db.engine", "lt.os.build", "lt.never", "lt.agent.floor",
	}
	if len(entries) != len(wantIDs) {
		t.Fatalf("entries = %d, want %d", len(entries), len(wantIDs))
	}
	for i, entry := range entries {
		if entry.EntryID != wantIDs[i] {
			t.Fatalf("entry[%d] = %q, want %q", i, entry.EntryID, wantIDs[i])
		}
		if entry.OfferMode != "when_required" || entry.StartMode != "unattended" {
			t.Fatalf("%s offer/start = %q/%q", entry.EntryID, entry.OfferMode, entry.StartMode)
		}
		if entry.ExecutorID != "exec.statement_batch" || entry.ExecutorRev != 1 {
			t.Fatalf("%s executor = %s@%d", entry.EntryID, entry.ExecutorID, entry.ExecutorRev)
		}
		var when matcher.PredicateDoc
		if err := json.Unmarshal(entry.WhenDoc, &when); err != nil {
			t.Fatalf("%s when: %v", entry.EntryID, err)
		}
		if err := matcher.ValidateExpr(when); err != nil {
			t.Fatalf("%s when is not a valid predicate: %v", entry.EntryID, err)
		}
		var requires matcher.PredicateDoc
		if err := json.Unmarshal(entry.RequiresDoc, &requires); err != nil {
			t.Fatalf("%s requires: %v", entry.EntryID, err)
		}
		if err := matcher.ValidateExpr(requires); err != nil {
			t.Fatalf("%s requires is not a valid predicate: %v", entry.EntryID, err)
		}
	}
	if got := string(entries[5].RequiresDoc); got != `{"all":[{"dim":"agent","op":"gte","value":"8.73"}]}` {
		t.Fatalf("agent floor requires = %s", got)
	}
	// The fence must only match below-floor hosts; above-floor hosts are pruned
	// instead of receiving a no-op plan step.
	if got := string(entries[5].WhenDoc); got != `{"all":[{"dim":"agent","op":"lt","value":"8.73"}]}` {
		t.Fatalf("agent floor when = %s", got)
	}
}

func TestProvidesMatchesStoreShape(t *testing.T) {
	set, err := buildFixtureSet("lt", 20, 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildFixtureSet: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(set.ProvidesJSON, &raw); err != nil {
		t.Fatalf("provides json: %v", err)
	}
	for _, key := range []string{"handlers", "ops", "executors", "probes"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("provides missing %q: %s", key, set.ProvidesJSON)
		}
	}
	var provides store.PackProvides
	if err := json.Unmarshal(set.ProvidesJSON, &provides); err != nil {
		t.Fatalf("provides decode: %v", err)
	}
	if len(provides.Probes) != 6 {
		t.Fatalf("probes = %d, want 6", len(provides.Probes))
	}
	kinds := map[string]string{}
	for _, probe := range provides.Probes {
		kinds[probe.Parameter] = probe.Kind
		if probe.Placement != "host" {
			t.Fatalf("probe %s placement = %q", probe.Parameter, probe.Placement)
		}
	}
	for parameter, want := range map[string]string{
		"app.config.counter": "file_read",
		"app.version.line":   "file_read",
		"os.build":           "wmi_query",
		"os.hostname":        "wmi_query",
		"app.registry.build": "registry_read",
		"db.engine.version":  "sql_query",
	} {
		if kinds[parameter] != want {
			t.Fatalf("probe %s kind = %q, want %q", parameter, kinds[parameter], want)
		}
	}
	for _, probe := range provides.Probes {
		if probe.Parameter == "db.engine.version" && probe.EndpointKind != "sqlserver" {
			t.Fatalf("db.engine.version endpointKind = %q", probe.EndpointKind)
		}
	}
}

func TestParseConfigDefaults(t *testing.T) {
	env := func(key string) string {
		switch key {
		case "DATABASE_URL":
			return "postgres://rel@localhost/db"
		case "ENGINE_API_KEY":
			return ""
		}
		return ""
	}
	cfg, err := parseConfig(nil, env)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.hosts != 800 || cfg.dueRate != 27 || cfg.dueConcurrency != 32 || cfg.paramsRate != 0.33 {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.duration != 120*time.Second || cfg.burst != 800 || cfg.burstWindow != 2*time.Second || cfg.warmup != 60*time.Second {
		t.Fatalf("duration defaults = %+v", cfg)
	}
	if cfg.key != "dev-key" || cfg.prefix != "lt" || cfg.keep || cfg.allowDirty {
		t.Fatalf("identity defaults = %+v", cfg)
	}
	if cfg.engine != "http://127.0.0.1:18080" {
		t.Fatalf("engine default = %q", cfg.engine)
	}
	if _, err := parseConfig([]string{"-prefix", "bad_"}, env); err == nil {
		t.Fatalf("prefix with LIKE metacharacter must be rejected")
	}
	if _, err := parseConfig([]string{"-dsn", ""}, func(string) string { return "" }); err == nil {
		t.Fatalf("missing DSN must be rejected")
	}
}

func TestValidateDueBody(t *testing.T) {
	body := []byte(`{"plan":[{"id":"lt.app.line"}],"ineligible":[{"entryId":"lt.agent.floor","reason":"requires not satisfied"}],` +
		`"supplyLockDigest":"sha256:x","vocabularyVersion":"v",` +
		`"collection":{"state":"collecting","requirements":[{"parameterId":"app.config.counter"}]},` +
		`"probePlan":{"requests":[{"parameterId":"app.config.counter"}]}}`)
	check, err := validateDueBody(body)
	if err != nil {
		t.Fatalf("validateDueBody: %v", err)
	}
	if len(check.PlanEntryIDs) != 1 || check.PlanEntryIDs[0] != "lt.app.line" {
		t.Fatalf("plan ids = %v", check.PlanEntryIDs)
	}
	if len(check.Ineligible) != 1 || check.Ineligible[0].EntryID != "lt.agent.floor" ||
		check.Ineligible[0].Reason != "requires not satisfied" {
		t.Fatalf("ineligible = %+v", check.Ineligible)
	}
	if check.CollectionRequirements != 1 || check.ProbePlanRequests != 1 {
		t.Fatalf("collection/probePlan = %d/%d, want 1/1", check.CollectionRequirements, check.ProbePlanRequests)
	}

	// The Engine always emits an empty collection object and a null probePlan
	// on a satisfied host; that is not a collection requirement.
	empty, err := validateDueBody([]byte(`{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v",` +
		`"collection":{"state":"ready","requirements":[],"entries":[]},"probePlan":null}`))
	if err != nil {
		t.Fatalf("validateDueBody empty: %v", err)
	}
	if empty.CollectionRequirements != 0 || empty.ProbePlanRequests != 0 {
		t.Fatalf("empty collection/probePlan = %d/%d", empty.CollectionRequirements, empty.ProbePlanRequests)
	}

	if _, err := validateDueBody([]byte(`{"plan":[]}`)); err == nil {
		t.Fatalf("missing keys must fail")
	}
	if _, err := validateDueBody([]byte(`{"plan":{},"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v"}`)); err == nil {
		t.Fatalf("non-array plan must fail")
	}
	if _, err := validateDueBody([]byte(`{"plan":[],"ineligible":[],"supplyLockDigest":null,"vocabularyVersion":"v","probePlan":[]}`)); err == nil {
		t.Fatalf("non-object probePlan must fail")
	}
	if err := validateParamsBody([]byte(`{"hostId":"lt-0001","parameters":[]}`)); err != nil {
		t.Fatalf("validateParamsBody: %v", err)
	}
	if err := validateParamsBody([]byte(`{"hostId":"lt-0001"}`)); err == nil {
		t.Fatalf("missing parameters must fail")
	}
}

// TestBuildFixtureSetMultiRelease pins the R>1 fixture: one disjoint entry set
// and one cohort predicate per release, a cohort dimension on every host, and a
// release-0 shape that still matches the single-release baseline.
func TestBuildFixtureSetMultiRelease(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	const releases = 3
	set, err := buildFixtureSet("lt", 9, releases, now)
	if err != nil {
		t.Fatalf("buildFixtureSet: %v", err)
	}
	if len(set.Releases) != releases {
		t.Fatalf("releases = %d, want %d", len(set.Releases), releases)
	}
	for index, release := range set.Releases {
		if release.ID != fixtureReleaseIDFor(index) {
			t.Fatalf("release[%d] id = %q", index, release.ID)
		}
		if want := fmt.Sprintf("lt-fleet-load-%d", index+1); release.Label != want {
			t.Fatalf("release[%d] label = %q, want %q", index, release.Label, want)
		}
		if len(release.Predicates) != 1 {
			t.Fatalf("release[%d] predicates = %d, want 1", index, len(release.Predicates))
		}
		var predicate map[string]any
		if err := json.Unmarshal(release.Predicates[0], &predicate); err != nil {
			t.Fatalf("release[%d] predicate: %v", index, err)
		}
	}
	if set.Releases[0].ID != fixtureReleaseID {
		t.Fatalf("release 0 id = %q, want %q", set.Releases[0].ID, fixtureReleaseID)
	}
	if got := len(set.Releases[0].EntryIDs); got != 6 {
		t.Fatalf("release 0 entries = %d, want the 6 baseline entries", got)
	}
	for index := 1; index < releases; index++ {
		if got := len(set.Releases[index].EntryIDs); got != 2 {
			t.Fatalf("release %d entries = %d, want 2", index, got)
		}
	}
	seen := map[string]int{}
	for _, release := range set.Releases {
		for _, entryID := range release.EntryIDs {
			seen[entryID]++
		}
	}
	for entryID, count := range seen {
		if count != 1 {
			t.Fatalf("entry %s belongs to %d releases, want disjoint sets", entryID, count)
		}
	}
	if got, want := len(set.Entries), 6+2*(releases-1); got != want {
		t.Fatalf("catalog entries = %d, want %d", got, want)
	}
	for i, host := range set.Hosts {
		var state struct {
			Dimensions map[string]any `json:"dimensions"`
		}
		if err := json.Unmarshal(host.StateDoc, &state); err != nil {
			t.Fatalf("host %s state: %v", host.HostID, err)
		}
		journal, ok := state.Dimensions["sql.shared"]
		if !ok {
			t.Fatalf("host %s has no sql.shared journal", host.HostID)
		}
		if got, want := int(journal.(float64)), fixtureCohortJournalBase+i%releases; got != want {
			t.Fatalf("host %s cohort journal = %d, want %d", host.HostID, got, want)
		}
	}

	// R=1 stays byte-compatible: the recorded journal value and no release
	// predicates.
	base, err := buildFixtureSet("lt", 9, 1, now)
	if err != nil {
		t.Fatalf("buildFixtureSet R=1: %v", err)
	}
	if len(base.Releases[0].Predicates) != 0 {
		t.Fatalf("R=1 release predicates = %d, want 0", len(base.Releases[0].Predicates))
	}
	var state struct {
		Dimensions map[string]any `json:"dimensions"`
	}
	if err := json.Unmarshal(base.Hosts[0].StateDoc, &state); err != nil {
		t.Fatal(err)
	}
	if got := int(state.Dimensions["sql.shared"].(float64)); got != fixtureCohortJournalBase {
		t.Fatalf("R=1 sql.shared = %d, want %d", got, fixtureCohortJournalBase)
	}
}

// TestFixtureInvariants pins the per-tier /due assertions the warm-up enforces.
func TestFixtureInvariants(t *testing.T) {
	inv := newFixtureInvariants("lt", 1)
	due := fixtureHost{HostID: "lt-0001", Tier: hostTierDue}
	aligned := fixtureHost{HostID: "lt-0075", Tier: hostTierAligned}
	lowAgent := fixtureHost{HostID: "lt-0096", Tier: hostTierLowAgent}

	if err := inv.check(due, dueCheck{PlanEntryIDs: []string{"lt.app.line"}}); err != nil {
		t.Fatalf("due-tier with a step must pass: %v", err)
	}
	if err := inv.check(due, dueCheck{}); err == nil {
		t.Fatalf("due-tier with an empty plan must fail")
	}
	if err := inv.check(aligned, dueCheck{}); err != nil {
		t.Fatalf("aligned with no steps must pass: %v", err)
	}
	if err := inv.check(aligned, dueCheck{PlanEntryIDs: []string{"lt.agent.floor"}}); err == nil {
		t.Fatalf("aligned with a plan step must fail")
	}
	if err := inv.check(aligned, dueCheck{Ineligible: []dueIneligible{{EntryID: "lt.app.counter", Reason: "unknown dimension app.config.counter"}}}); err == nil {
		t.Fatalf("aligned with a fixture entry ineligible must fail")
	}
	if err := inv.check(lowAgent, dueCheck{Ineligible: []dueIneligible{{EntryID: "lt.agent.floor", Reason: "requires not satisfied"}}}); err != nil {
		t.Fatalf("below-floor host with the fence ineligible must pass: %v", err)
	}
	if err := inv.check(lowAgent, dueCheck{}); err == nil {
		t.Fatalf("below-floor host without the fence ineligible must fail")
	}
	if err := inv.check(due, dueCheck{PlanEntryIDs: []string{"lt.app.line"}, CollectionRequirements: 1}); err == nil {
		t.Fatalf("collection requirements without a probePlan must fail")
	}
	if err := inv.check(aligned, dueCheck{ProbePlanRequests: 2}); err == nil {
		t.Fatalf("probePlan requests without collection requirements must fail")
	}
	if err := inv.check(due, dueCheck{PlanEntryIDs: []string{"lt.app.line"}, CollectionRequirements: 1, ProbePlanRequests: 1}); err != nil {
		t.Fatalf("matching collection/probePlan must pass: %v", err)
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 3); got != "abc..." {
		t.Fatalf("truncate = %q", got)
	}
	if got := truncate("abc", 3); got != "abc" {
		t.Fatalf("truncate short = %q", got)
	}
}
