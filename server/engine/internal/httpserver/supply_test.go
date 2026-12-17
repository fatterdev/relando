package httpserver

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
)

// A persisted release lock pins executor-required parameters only. Condition-
// driven collection parameters are outside the lock (D11) and must keep their
// provider selection instead of being filtered away as no-provider.
func TestFilterProvidersByLockKeepsConditionOnlyProviders(t *testing.T) {
	lock := supply.ReleaseSupplyLock{
		Parameters: []supply.LockParameter{{ID: "db.engine.version"}},
		Providers: []supply.LockProvider{{
			ParameterID: "db.engine.version", ProviderRef: "ext.pinned@1",
			ContentHash: "hash1", SigningKeyID: "key1",
		}},
	}
	providers := []supply.ProviderCandidate{
		{ParameterID: "db.engine.version", ProviderRef: "ext.pinned@1", ContentHash: "hash1", SigningKeyID: "key1"},
		{ParameterID: "db.engine.version", ProviderRef: "ext.other@1", ContentHash: "hash2"},
		{ParameterID: "db.engine.version", ProviderRef: "ext.pinned@1", ContentHash: "hash1", SigningKeyID: "other-key"},
		{ParameterID: "app.config.counter", ProviderRef: "ext.condition@1", ContentHash: "hash3"},
	}
	out := filterProvidersByLock(providers, lock)
	if len(out) != 2 {
		t.Fatalf("filtered providers = %+v, want the pinned db provider and the condition provider", out)
	}
	found := map[string]bool{}
	for _, provider := range out {
		found[provider.ParameterID+"@"+provider.ProviderRef+"@"+provider.SigningKeyID] = true
	}
	if !found["db.engine.version@ext.pinned@1@key1"] {
		t.Fatalf("pinned provider missing: %+v", out)
	}
	if found["db.engine.version@ext.other@1@"] {
		t.Fatalf("unpinned provider for a locked parameter must be dropped: %+v", out)
	}
	if found["db.engine.version@ext.pinned@1@other-key"] {
		t.Fatalf("provider with a different signing key must be dropped: %+v", out)
	}
	if !found["app.config.counter@ext.condition@1@"] {
		t.Fatalf("condition-only provider must survive lock filtering: %+v", out)
	}
}

// A release lock may pin platform-disjoint providers for one parameter; the
// host resolver narrows the set by host platform. Both providers must survive
// lock filtering, and the platform-specific one must be selected per host.
func TestFilterProvidersByLockKeepsPlatformDisjointProviders(t *testing.T) {
	lock := supply.ReleaseSupplyLock{
		Parameters: []supply.LockParameter{{ID: "os.build"}},
		Providers: []supply.LockProvider{
			{ParameterID: "os.build", ProviderRef: "ext.probe.windows@1", ContentHash: "hash-win"},
			{ParameterID: "os.build", ProviderRef: "ext.probe.linux@1", ContentHash: "hash-linux"},
		},
	}
	providers := []supply.ProviderCandidate{
		{ParameterID: "os.build", ProviderRef: "ext.probe.windows@1", ContentHash: "hash-win", Platforms: []string{"windows"}},
		{ParameterID: "os.build", ProviderRef: "ext.probe.linux@1", ContentHash: "hash-linux", Platforms: []string{"linux"}},
		{ParameterID: "os.build", ProviderRef: "ext.probe.other@1", ContentHash: "hash-other"},
	}
	out := filterProvidersByLock(providers, lock)
	if len(out) != 2 {
		t.Fatalf("filtered providers = %+v, want both platform providers", out)
	}
	for _, provider := range out {
		if provider.ProviderRef == "ext.probe.other@1" {
			t.Fatalf("unpinned provider must be dropped: %+v", out)
		}
	}
}

func TestDimsFromStateFiltersForeignProviderObservation(t *testing.T) {
	state := []byte(`{
		"dimensions": {"sql.shared": 51},
		"probeApi": 2,
		"endpoints": [{"endpointId":"ep1","kind":"sqlserver"}]
	}`)
	observations := []supply.Observation{{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", Status: supply.StatusOK,
		ProviderRef: "ext.probe.a@1", ProviderContentHash: "hash-a",
		ObservedAt: time.Now().UTC(),
	}}
	allowedA := map[string]supply.ProviderIdentity{
		supply.ObservationKey("db.engine.version", "ep1"): {ProviderRef: "ext.probe.a@1", ContentHash: "hash-a"},
	}
	dims := dimsFromStateWithAppliedFiltered(state, nil, observations, allowedA)
	if dims["db.engine.version"] != "16.0.4125.3" {
		t.Fatalf("selected provider observation = %+v", dims)
	}
	allowedB := map[string]supply.ProviderIdentity{
		supply.ObservationKey("db.engine.version", "ep1"): {ProviderRef: "ext.probe.b@1", ContentHash: "hash-b"},
	}
	dims = dimsFromStateWithAppliedFiltered(state, nil, observations, allowedB)
	if _, ok := dims["db.engine.version"]; ok {
		t.Fatalf("foreign provider observation must be ignored: %+v", dims)
	}
	if dims["sql.shared"] != float64(51) {
		t.Fatalf("unrelated dims must survive: %+v", dims)
	}
}
