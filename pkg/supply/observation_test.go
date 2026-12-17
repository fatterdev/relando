package supply_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

func TestApplyObservationsFreshAndStale(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	endpoints := []supply.Endpoint{{EndpointID: "ep1", Kind: "sqlserver", Scope: "instance"}}
	fresh := supply.Observation{
		ParameterID: "db.engine.version", EndpointID: "ep1", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: now.Add(-10 * time.Minute), Status: supply.StatusOK,
	}
	dims := map[string]any{"db.engine.version": "stale-seed", "dbEngineVersion": "legacy-seed"}
	supply.ApplyObservations(dims, []supply.Observation{fresh}, catalog, endpoints, now)
	if dims["db.engine.version"] != "16.0.4125.3" || dims["dbEngineVersion"] != "16.0.4125.3" {
		t.Fatalf("fresh overlay = %+v", dims)
	}

	stale := fresh
	stale.ObservedAt = now.Add(-2 * time.Hour)
	dims = map[string]any{"db.engine.version": "stale-seed", "dbEngineVersion": "legacy-seed"}
	supply.ApplyObservations(dims, []supply.Observation{stale}, catalog, endpoints, now)
	if _, ok := dims["db.engine.version"]; ok {
		t.Fatalf("stale observation must clear the canonical dim: %+v", dims)
	}
	if dims["dbEngineVersion"] != "legacy-seed" {
		t.Fatalf("legacy alias must remain during the bridge window: %+v", dims)
	}
}

func TestApplyObservationsRejectsWrongEndpointAndNonObserved(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	endpoints := []supply.Endpoint{{EndpointID: "ep1", Kind: "sqlserver", Scope: "instance"}}
	dims := map[string]any{"db.engine.version": "seed", "sql.shared": 51}
	observations := []supply.Observation{
		{ParameterID: "db.engine.version", EndpointID: "ep2", SchemaVersion: 1, Value: "16.0.4125.3", ObservedAt: now, Status: supply.StatusOK},
		{ParameterID: "sql.shared", EndpointID: "", SchemaVersion: 1, Value: 99, ObservedAt: now, Status: supply.StatusOK},
	}
	supply.ApplyObservations(dims, observations, catalog, endpoints, now)
	if _, ok := dims["db.engine.version"]; ok {
		t.Fatalf("observation for a different endpoint must not set the dim: %+v", dims)
	}
	if dims["sql.shared"] != 51 {
		t.Fatalf("non-observed parameter must not be overlaid: %+v", dims)
	}
}

func TestEffectiveStatusBoundary(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	obs := supply.Observation{ObservedAt: now.Add(-time.Hour), Status: supply.StatusOK}
	status, _ := supply.EffectiveStatus(&obs, time.Hour, now)
	if status != supply.EffectiveStale {
		t.Fatalf("exact TTL boundary = %s, want stale", status)
	}
	obs.ObservedAt = now.Add(-time.Hour + time.Second)
	status, _ = supply.EffectiveStatus(&obs, time.Hour, now)
	if status != supply.EffectiveOK {
		t.Fatalf("inside TTL = %s, want ok", status)
	}
}

func TestValidateValueNoCoercion(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	p, ok := catalog.Lookup("db.engine.version")
	if !ok {
		t.Fatal("db.engine.version missing")
	}
	if err := supply.ValidateValue(p, "16.0.4125.3"); err != nil {
		t.Fatalf("valid version rejected: %v", err)
	}
	for _, bad := range []any{"not-a-version", 16.0, ""} {
		if err := supply.ValidateValue(p, bad); err == nil {
			t.Fatalf("invalid value %v accepted", bad)
		}
	}
}

// TestSRBaselineValueValidation pins the v1 value rules before SR1 moves them
// into pkg/paramcatalog: no coercion, domain applied only to version, enum
// without values accepting any string, and json accepting any value.
func TestSRBaselineValueValidation(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	floor := func(id string) paramcatalog.Parameter {
		t.Helper()
		// SR4 moved the active floor to v2; this table pins the frozen v1
		// value rules, so it resolves the v1 twin explicitly.
		p, ok := catalog.LookupVersion(id, 1)
		if !ok {
			t.Fatalf("v1 floor parameter %q missing", id)
		}
		return p
	}
	enum := paramcatalog.Parameter{ID: "sr.enum", Type: paramcatalog.TypeEnum}
	jsonParam := paramcatalog.Parameter{ID: "sr.json", Type: paramcatalog.TypeJSON}
	integerDomain := paramcatalog.Parameter{ID: "sr.integer", Type: paramcatalog.TypeInteger, Domain: `^[0-9]+$`}
	stringDomain := paramcatalog.Parameter{ID: "sr.string", Type: paramcatalog.TypeString, Domain: `^[a-z]+$`}
	duration := paramcatalog.Parameter{ID: "sr.duration", Type: paramcatalog.TypeDuration}
	boolean := paramcatalog.Parameter{ID: "sr.boolean", Type: paramcatalog.TypeBoolean}

	cases := []struct {
		name  string
		param paramcatalog.Parameter
		value any
		want  string
	}{
		{"version_valid", floor("db.engine.version"), "16.0.4125.3", ""},
		{"version_invalid", floor("db.engine.version"), "not-a-version", "does not match"},
		{"version_non_string", floor("db.engine.version"), 16.0, "not a version string"},
		{"version_empty", floor("db.engine.version"), "", "not a version string"},
		{"integer_valid", floor("app.config.counter"), 42, ""},
		{"integer_negative_accepted", floor("app.config.counter"), -5, ""},
		{"integer_string_rejected", floor("app.config.counter"), "42", "not an integer"},
		{"integer_fraction_rejected", floor("app.config.counter"), 42.5, "not an integer"},
		{"string_valid", floor("os.build"), "19045", ""},
		{"string_non_string", floor("os.build"), 19045, "not a string"},
		{"version_line_valid", floor("app.version.line"), "8.73", ""},
		{"version_line_invalid", floor("app.version.line"), "v8", "does not match"},
		{"derived_integer_valid", floor("sql.shared"), 51, ""},
		{"derived_integer_string", floor("sql.shared"), "51", "not an integer"},
		{"enum_any_string_accepted", enum, "anything", ""},
		{"enum_non_string_rejected", enum, 1, "not a string"},
		{"json_object_accepted", jsonParam, map[string]any{"a": 1}, ""},
		{"json_string_accepted", jsonParam, "x", ""},
		{"integer_domain_ignored", integerDomain, -5, ""},
		{"string_domain_ignored", stringDomain, "123", ""},
		{"duration_valid", duration, "1h", ""},
		{"duration_invalid", duration, "nope", "not a duration"},
		{"duration_non_string", duration, 1, "not a duration string"},
		{"boolean_valid", boolean, true, ""},
		{"boolean_invalid", boolean, "true", "not a boolean"},
	}
	for _, tc := range cases {
		err := supply.ValidateValue(tc.param, tc.value)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: expected error containing %q, got nil", tc.name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want substring %q", tc.name, err.Error(), tc.want)
		}
	}
}

// TestSR1CatalogConstraintViaSupplyWrapper proves the v1 supply entry point now
// delegates to the catalog validator: a v2 constraint is enforced without a
// second rule set.
func TestSR1CatalogConstraintViaSupplyWrapper(t *testing.T) {
	max := int64(10)
	p := paramcatalog.Parameter{
		ID:   "sr.int",
		Type: paramcatalog.TypeInteger,
		Constraints: &paramcatalog.Constraints{
			Max: &max,
		},
	}
	if err := supply.ValidateValue(p, 11); err == nil {
		t.Fatal("v2 max constraint was not enforced through supply.ValidateValue")
	}
	if err := supply.ValidateValue(p, 5); err != nil {
		t.Fatalf("valid value rejected through supply.ValidateValue: %v", err)
	}
}

func TestApplyObservationsFilteredProvider(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	endpoints := []supply.Endpoint{{EndpointID: "ep1", Kind: "sqlserver", Scope: "instance"}}
	obsA := supply.Observation{
		ParameterID: "db.engine.version", EndpointID: "ep1", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: now, Status: supply.StatusOK,
		ProviderRef: "ext.probe.a@1", ProviderContentHash: "hash-a",
	}
	obsB := obsA
	obsB.Value = "15.0.2000.5"
	obsB.ProviderRef = "ext.probe.b@1"
	obsB.ProviderContentHash = "hash-b"
	allowed := map[string]supply.ProviderIdentity{
		supply.ObservationKey("db.engine.version", "ep1"): {
			ProviderRef: "ext.probe.a@1", ContentHash: "hash-a",
		},
	}
	dims := map[string]any{}
	supply.ApplyObservationsFiltered(dims, []supply.Observation{obsB}, catalog, endpoints, now, allowed)
	if _, ok := dims["db.engine.version"]; ok {
		t.Fatalf("foreign provider observation must be ignored: %+v", dims)
	}
	supply.ApplyObservationsFiltered(dims, []supply.Observation{obsA}, catalog, endpoints, now, allowed)
	if dims["db.engine.version"] != "16.0.4125.3" {
		t.Fatalf("selected provider observation = %+v", dims)
	}
	hashMismatch := obsA
	hashMismatch.ProviderContentHash = "other-hash"
	dims = map[string]any{}
	supply.ApplyObservationsFiltered(dims, []supply.Observation{hashMismatch}, catalog, endpoints, now, allowed)
	if _, ok := dims["db.engine.version"]; ok {
		t.Fatalf("content hash mismatch must be ignored: %+v", dims)
	}
}

func TestSelectObservationProviders(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	h := host()
	h.Platform = "windows"
	providers := []supply.ProviderCandidate{
		provider(),
		{
			ParameterID: "os.build", ProviderRef: "ext.probe.os@1", ContentHash: "hash-os",
			Trust: "lab", ProbeKind: "wmi_query", Platforms: []string{"windows"},
		},
	}
	selected := supply.SelectObservationProviders(catalog, h, providers)
	if got := selected[supply.ObservationKey("db.engine.version", "ep1")]; got.ProviderRef != "ext.demo.probe@1" {
		t.Fatalf("db.engine.version selection = %+v", got)
	}
	if got := selected[supply.ObservationKey("os.build", "")]; got.ProviderRef != "ext.probe.os@1" {
		t.Fatalf("os.build selection = %+v", got)
	}
	if _, ok := selected[supply.ObservationKey("app.version.line", "")]; ok {
		t.Fatal("parameter without a provider must not be selected")
	}
}

func TestCollectionDetail(t *testing.T) {
	if got := supply.CollectionDetail(" probe\n error\t detail "); got != "probe error detail" {
		t.Fatalf("detail = %q", got)
	}
	long := make([]byte, 600)
	for i := range long {
		long[i] = 'x'
	}
	if got := supply.CollectionDetail(string(long)); len(got) != 515 || got[len(got)-3:] != "..." {
		t.Fatalf("capped detail length = %d, suffix = %q", len(got), got[len(got)-3:])
	}
}

func TestProviderIdentityAlternatives(t *testing.T) {
	identity := supply.ProviderIdentity{
		ProviderRef: "ext.probe.a@1",
		Alternatives: []supply.ProviderIdentity{
			{ProviderRef: "ext.probe.b@1"},
		},
	}
	if !identity.Matches(supply.Observation{ProviderRef: "ext.probe.a@1"}) {
		t.Fatal("primary provider must match")
	}
	if !identity.Matches(supply.Observation{ProviderRef: "ext.probe.b@1"}) {
		t.Fatal("alternative provider must match")
	}
	if identity.Matches(supply.Observation{ProviderRef: "ext.probe.c@1"}) {
		t.Fatal("unlisted provider must not match")
	}
}

func TestSelectObservationProvidersAmbiguousAlternatives(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	second := provider()
	second.ProviderRef = "ext.demo.probe.b@1"
	second.ContentHash = "probehash-b"
	selected := supply.SelectObservationProviders(catalog, host(), []supply.ProviderCandidate{provider(), second})
	identity := selected[supply.ObservationKey("db.engine.version", "ep1")]
	if identity.ProviderRef == "" || len(identity.Alternatives) != 1 {
		t.Fatalf("ambiguous selection = %+v, want primary + one alternative", identity)
	}
	if !identity.Matches(supply.Observation{ProviderRef: "ext.demo.probe@1"}) ||
		!identity.Matches(supply.Observation{ProviderRef: "ext.demo.probe.b@1"}) {
		t.Fatalf("both admitted providers must match: %+v", identity)
	}
}
