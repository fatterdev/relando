package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// TestFleetRowStateCollectionPrecedence pins the state precedence: activity
// states win, a collecting host with an empty plan reads `collecting` (never
// `ineligible`), and a host that still has steps stays `partial`.
func TestFleetRowStateCollectionPrecedence(t *testing.T) {
	host := store.HostSnapshotRow{
		HostID: "h1",
		State:  json.RawMessage(`{"dimensions":{"agent":"8.80"}}`),
	}
	ready := supply.CollectionState{State: supply.CollectionReady}
	collecting := supply.CollectionState{
		State: supply.CollectionCollecting,
		Requirements: []supply.CollectionRequirement{{
			ID: "db.engine.version@ep1", ParameterID: "db.engine.version", EndpointID: "ep1",
			ProviderRef: "ext.it@1", Reason: supply.CollectionReasonMissing,
		}},
		Entries: []supply.CollectionEntry{{EntryID: "e1", Status: supply.CollectionCollecting}},
	}
	emptyPlan := matcher.PlanResult{}
	ineligiblePlan := matcher.PlanResult{Ineligible: []matcher.Ineligible{
		{EntryID: "e1", Reason: "unknown dimension db.engine.version"},
	}}
	stepPlan := matcher.PlanResult{Steps: []matcher.Entry{{ID: "e1"}}}
	needsConfirmPlan := matcher.PlanResult{PlanNeedsConfirm: true, PlanDigest: "sha256:plan"}

	cases := []struct {
		name       string
		host       store.HostSnapshotRow
		plan       matcher.PlanResult
		collection supply.CollectionState
		jobs       []map[string]any
		term       store.TerminalJobSummary
		hasTerm    bool
		confirmed  string
		wantState  string
		wantReason string
	}{
		{
			name: "collecting empty plan", host: host, plan: ineligiblePlan, collection: collecting,
			wantState: "collecting", wantReason: "collecting db.engine.version@ep1 (missing)",
		},
		{
			name: "collecting with steps stays partial", host: host, plan: stepPlan, collection: collecting,
			wantState: "partial",
		},
		{
			name: "ready keeps ineligible", host: host, plan: ineligiblePlan, collection: ready,
			wantState: "ineligible", wantReason: "e1: unknown dimension db.engine.version",
		},
		{
			name: "ready empty plan satisfied", host: host, plan: emptyPlan, collection: ready,
			wantState: "satisfied",
		},
		{
			name: "installing wins over collecting", host: host, plan: emptyPlan, collection: collecting,
			jobs:      []map[string]any{{"state": "installing"}},
			wantState: "installing",
		},
		{
			name: "pending-confirm wins over collecting", host: host, plan: needsConfirmPlan, collection: collecting,
			wantState: "pending-confirm",
		},
		{
			name: "lease-held wins over collecting", host: store.HostSnapshotRow{
				HostID: "h1", State: json.RawMessage(`{"dimensions":{},"installingJobId":"job-1"}`),
			}, plan: emptyPlan, collection: collecting,
			wantState: "lease-held",
		},
		{
			name: "missing wins over collecting", host: store.HostSnapshotRow{HostID: "h1"},
			plan: emptyPlan, collection: collecting,
			wantState: "missing", wantReason: "no ObservedState reported",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotState, gotReason := fleetRowState(tc.host, tc.plan, tc.collection, tc.jobs, tc.term, tc.hasTerm, tc.confirmed, nil, nil)
			if gotState != tc.wantState {
				t.Fatalf("state = %q, want %q (reason %q)", gotState, tc.wantState, gotReason)
			}
			if gotReason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", gotReason, tc.wantReason)
			}
		})
	}
}

// TestFleetRowStateHostScopeRequirement covers the host-scope reason form (no
// endpoint) and the defensive empty-requirement form.
func TestFleetRowStateHostScopeRequirement(t *testing.T) {
	host := store.HostSnapshotRow{HostID: "h1", State: json.RawMessage(`{"dimensions":{}}`)}
	collection := supply.CollectionState{
		State: supply.CollectionCollecting,
		Requirements: []supply.CollectionRequirement{{
			ParameterID: "os.build", Reason: supply.CollectionReasonStale,
		}},
	}
	state, reason := fleetRowState(host, matcher.PlanResult{}, collection, nil, store.TerminalJobSummary{}, false, "", nil, nil)
	if state != "collecting" || reason != "collecting os.build (stale)" {
		t.Fatalf("state=%q reason=%q, want collecting/collecting os.build (stale)", state, reason)
	}
	if got := collectionRowReason(supply.CollectionState{State: supply.CollectionCollecting}); got != "collecting" {
		t.Fatalf("empty requirement reason = %q, want collecting", got)
	}
}

// TestFleetStateFilterQuery validates the ?state= filter parser.
func TestFleetStateFilterQuery(t *testing.T) {
	cases := []struct {
		raw     string
		want    []string
		wantErr bool
	}{
		{"", nil, false},
		{"collecting", []string{"collecting"}, false},
		{"collecting,ineligible", []string{"collecting", "ineligible"}, false},
		{" collecting , ", []string{"collecting"}, false},
		{"nope", nil, true},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet?state="+url.QueryEscape(tc.raw), nil)
		got, err := stateFilterFromQuery(req)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("state=%q: want an error", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Fatalf("state=%q: %v", tc.raw, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("state=%q: got %v, want %v", tc.raw, got, tc.want)
		}
		for _, want := range tc.want {
			if _, ok := got[want]; !ok {
				t.Fatalf("state=%q: got %v, want %v", tc.raw, got, tc.want)
			}
		}
	}
}

// fleetCollectionBenchFixture builds the 800-host fixture: one open release,
// five entries, probe providers for the two collectable conditions. One third of
// the hosts miss the counter observation, so they are collecting; the rest plan
// steps.
func fleetCollectionBenchFixture(b *testing.B) *fleetSnapshot {
	b.Helper()
	b.Setenv("ENGINE_PACK_TRUST", "")
	hosts := benchmarkHosts(800)
	entries := benchmarkEntries()
	releases := []store.OpenRelease{{
		ReleaseID: "bench-release",
		Policy:    json.RawMessage(`{"canaryPercent":100}`),
		EntryIDs:  []string{"bench.app.counter", "bench.app.line", "bench.db", "bench.agent", "bench.never"},
	}}
	packs := []store.EnabledPack{{
		ID: "ext.bench.probes", Rev: 1, ContentHash: "bench-content-hash",
		Provides: &store.PackProvides{Probes: []store.ProbeDecl{
			{Parameter: "app.config.counter", Kind: "file_read", Capabilities: []string{"fs_read"}, Placement: "host"},
			{Parameter: "db.engine.version", Kind: "sql_query", EndpointKind: "sqlserver", Capabilities: []string{"store_read"}, Placement: "host"},
		}},
	}}
	applied := map[string]map[string]struct{}{}
	observations := map[string][]supply.Observation{}
	now := time.Now().UTC()
	for i, h := range hosts {
		if i%3 == 0 {
			applied[h.HostID] = map[string]struct{}{"bench.app.line": {}}
		}
		obs := benchmarkObservations(h.HostID, now)
		for j := range obs {
			obs[j].ProviderRef = "ext.bench.probes@1"
		}
		if i%3 == 1 {
			// Missing collectable observation: the counter entry is collecting.
			obs = withoutObservation(obs, "app.config.counter")
		}
		observations[h.HostID] = obs
	}
	pass, err := evaluateReleasesAcrossFleet(hosts, entries, releases, applied, observations)
	if err != nil {
		b.Fatalf("fleet evaluation: %v", err)
	}
	return &fleetSnapshot{
		builtAt:      now,
		hosts:        hosts,
		entries:      entries,
		releases:     releases,
		packs:        packs,
		applied:      applied,
		observations: observations,
		evals:        pass.evals,
		waves:        pass.waves,
		releaseLocks: map[string]supply.ReleaseSupplyLock{},
	}
}

// BenchmarkBuildFleetCollection800 measures the collection projection alone:
// the per-host work the snapshot rebuild adds on top of the matcher pass.
func BenchmarkBuildFleetCollection800(b *testing.B) {
	snap := fleetCollectionBenchFixture(b)
	srv := &Server{Metrics: NewMetrics()}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := srv.buildFleetCollection(snap); err != nil {
			b.Fatalf("collection projection: %v", err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(collectingHosts(snap)), "collecting-hosts")
}

// BenchmarkFleetSnapshotRebuild800 measures the CPU part of one full snapshot
// rebuild (matcher pass + collection projection) at 800 hosts. The budget for
// the collection workstream is a rebuild of at most 250 ms at 800 hosts.
func BenchmarkFleetSnapshotRebuild800(b *testing.B) {
	snap := fleetCollectionBenchFixture(b)
	srv := &Server{Metrics: NewMetrics()}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pass, err := evaluateReleasesAcrossFleet(snap.hosts, snap.entries, snap.releases, snap.applied, snap.observations)
		if err != nil {
			b.Fatalf("fleet evaluation: %v", err)
		}
		snap.evals = pass.evals
		snap.waves = pass.waves
		if err := srv.buildFleetCollection(snap); err != nil {
			b.Fatalf("collection projection: %v", err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(collectingHosts(snap)), "collecting-hosts")
}

func collectingHosts(snap *fleetSnapshot) int {
	collecting := 0
	for _, state := range snap.collection {
		if state.State == supply.CollectionCollecting {
			collecting++
		}
	}
	return collecting
}

func withoutObservation(in []supply.Observation, parameterID string) []supply.Observation {
	out := make([]supply.Observation, 0, len(in))
	for _, obs := range in {
		if obs.ParameterID == parameterID {
			continue
		}
		out = append(out, obs)
	}
	return out
}
