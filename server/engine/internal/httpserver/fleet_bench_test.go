package httpserver

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// BenchmarkEvaluateReleasesAcrossFleet800 measures the per-request fleet
// evaluation cost that /due and /parameters pay today: one pass over 800
// hosts, one open release, six entries. The number is the CPU headroom input
// for the pilot decision (C6): at 27 /due per second the Engine pays this
// benchmark once per request.
func BenchmarkEvaluateReleasesAcrossFleet800(b *testing.B) {
	hosts := benchmarkHosts(800)
	entries := benchmarkEntries()
	releases := []store.OpenRelease{{
		ReleaseID: "bench-release",
		Policy:    json.RawMessage(`{"canaryPercent":100}`),
		EntryIDs:  []string{"bench.app.counter", "bench.app.line", "bench.db", "bench.agent", "bench.never"},
	}}
	applied := map[string]map[string]struct{}{}
	observations := map[string][]supply.Observation{}
	now := time.Now().UTC()
	for i, h := range hosts {
		if i%3 == 0 {
			applied[h.HostID] = map[string]struct{}{"bench.app.line": {}}
		}
		observations[h.HostID] = benchmarkObservations(h.HostID, now)
	}

	b.ReportAllocs()
	allowed := benchmarkAllowedByHost(b, hosts)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := evaluateReleasesAcrossFleetWithFilter(hosts, entries, releases, applied, observations, allowed, matcher.DefaultVocabulary()); err != nil {
			b.Fatalf("fleet evaluation: %v", err)
		}
	}
}

// BenchmarkEvaluateReleasesAcrossFleet800R3 measures the same fleet pass with
// three open releases and ten entries: the rebuild is allowed to stay O(R×H)
// (A4, informational), while the per-request path must not. It runs the
// production provider-filtered path, not the unfiltered test wrapper.
func BenchmarkEvaluateReleasesAcrossFleet800R3(b *testing.B) {
	hosts := benchmarkHosts(800)
	entries := benchmarkEntries()
	entries = append(entries,
		benchmarkCohortEntry("bench.r2.os.build", 40),
		benchmarkCohortEntry("bench.r3.os.build", 50),
	)
	releases := []store.OpenRelease{
		{ReleaseID: "bench-release", Policy: json.RawMessage(`{"canaryPercent":100}`),
			EntryIDs: []string{"bench.app.counter", "bench.app.line", "bench.db", "bench.agent", "bench.never"}},
		{ReleaseID: "bench-release-2", Policy: json.RawMessage(`{"canaryPercent":100}`),
			EntryIDs: []string{"bench.r2.os.build"}},
		{ReleaseID: "bench-release-3", Policy: json.RawMessage(`{"canaryPercent":100}`),
			EntryIDs: []string{"bench.r3.os.build"}},
	}
	applied := map[string]map[string]struct{}{}
	observations := map[string][]supply.Observation{}
	now := time.Now().UTC()
	for i, h := range hosts {
		if i%3 == 0 {
			applied[h.HostID] = map[string]struct{}{"bench.app.line": {}}
		}
		observations[h.HostID] = benchmarkObservations(h.HostID, now)
	}

	b.ReportAllocs()
	allowed := benchmarkAllowedByHost(b, hosts)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := evaluateReleasesAcrossFleetWithFilter(hosts, entries, releases, applied, observations, allowed, matcher.DefaultVocabulary()); err != nil {
			b.Fatalf("fleet evaluation: %v", err)
		}
	}
}

// benchmarkAllowedByHost builds the production provider-filtered observation
// overlay for the benchmark fleet (the fixture pack's six probes).
func benchmarkAllowedByHost(b *testing.B, hosts []store.HostSnapshotRow) map[string]map[string]supply.ProviderIdentity {
	b.Helper()
	providers := benchmarkProviders()
	allowed := make(map[string]map[string]supply.ProviderIdentity, len(hosts))
	for _, h := range hosts {
		filter, err := hostObservationFilterWithProviders(h.State, providers, nil)
		if err != nil {
			b.Fatalf("observation filter: %v", err)
		}
		allowed[h.HostID] = filter
	}
	return allowed
}

func benchmarkProviders() []supply.ProviderCandidate {
	base := supply.ProviderCandidate{ProviderRef: "ext.load.probes@1", Trust: "lab", Placement: "host"}
	out := make([]supply.ProviderCandidate, 0, 6)
	for _, parameterID := range []string{
		"app.config.counter", "app.version.line", "os.build", "os.hostname", "app.registry.build",
	} {
		provider := base
		provider.ParameterID = parameterID
		out = append(out, provider)
	}
	endpoint := base
	endpoint.ParameterID = "db.engine.version"
	endpoint.EndpointKinds = []string{"sqlserver"}
	out = append(out, endpoint)
	return out
}

func benchmarkCohortEntry(id string, priority int) matcher.Entry {
	var w matcher.PredicateDoc
	_ = json.Unmarshal([]byte(`{"all":[{"dim":"os.build","op":"lt","value":"10.0.22631"}]}`), &w)
	return matcher.Entry{
		ID: id, Family: "bench", Rev: 0, Priority: priority,
		When: w, Offer: "when_required", Start: "unattended",
		ExecutorID: "exec.statement_batch", ExecutorRev: 1,
	}
}

func benchmarkHosts(n int) []store.HostSnapshotRow {
	hosts := make([]store.HostSnapshotRow, 0, n)
	now := time.Now().UTC()
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("bench-%04d", i)
		agent := "8.73"
		if i%20 == 0 {
			agent = "8.60"
		}
		doc, _ := json.Marshal(map[string]any{
			"reportedAt": now.Format(time.RFC3339),
			"dimensions": map[string]any{
				"agent": agent, "net.shared": 7.7, "sql.shared": 52, "windowsVersion": "10.0.22631",
			},
			"platform": "windows", "probeApi": 2, "vocabularyVersion": matcher.VocabularyVersion,
			"endpoints": []map[string]string{{"endpointId": "sql-main", "kind": "sqlserver"}},
		})
		hosts = append(hosts, store.HostSnapshotRow{HostID: id, State: doc, LastSeenAt: &now})
	}
	return hosts
}

func benchmarkEntries() []matcher.Entry {
	entry := func(id, when, requires string, priority int) matcher.Entry {
		var w, r matcher.PredicateDoc
		_ = json.Unmarshal([]byte(when), &w)
		_ = json.Unmarshal([]byte(requires), &r)
		return matcher.Entry{
			ID: id, Family: "bench", Rev: 0, Priority: priority,
			When: w, Requires: r, Offer: "when_required", Start: "unattended",
			ExecutorID: "exec.statement_batch", ExecutorRev: 1,
		}
	}
	return []matcher.Entry{
		entry("bench.app.counter", `{"all":[{"dim":"app.config.counter","op":"lt","value":7}]}`, `{}`, 30),
		entry("bench.app.line", `{"all":[{"dim":"app.version.line","op":"lt","value":"7.7"}]}`, `{}`, 20),
		entry("bench.db", `{"all":[{"dim":"db.engine.version","op":"lt","value":"16.0"}]}`, `{}`, 15),
		entry("bench.agent", `{"all":[{"dim":"app.config.counter","op":"gte","value":7}]}`,
			`{"all":[{"dim":"agent","op":"gte","value":"8.73"}]}`, 10),
		entry("bench.never", `{"all":[{"dim":"net.shared","op":"lt","value":0}]}`, `{}`, 5),
	}
}

func benchmarkObservations(hostID string, now time.Time) []supply.Observation {
	base := supply.Observation{
		HostID: hostID, SchemaVersion: 1, Status: supply.StatusOK, ObservedAt: now,
		ProviderRef: "ext.load.probes@1", ProviderVersion: "1",
	}
	out := make([]supply.Observation, 0, 6)
	for _, p := range []struct {
		id    string
		value any
	}{
		{"app.config.counter", 6},
		{"app.version.line", "7.6"},
		{"os.build", "10.0.22631"},
		{"os.hostname", "bench-host"},
		{"app.registry.build", "7.6.0"},
	} {
		obs := base
		obs.ParameterID = p.id
		obs.Value = p.value
		out = append(out, obs)
	}
	obs := base
	obs.ParameterID = "db.engine.version"
	obs.EndpointID = "sql-main"
	obs.Value = "15.0.2000"
	out = append(out, obs)
	return out
}
