package httpserver

// C5/M5: the read-only pin assessment is the same decision as the pin gate, so
// the Portal can show the disabled reason before a write. These are pure tests;
// TestPinNoAdmittedEdge exercises the HTTP surface against the lab DB.

import (
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/auth"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func TestAssessPinEdges(t *testing.T) {
	manifest := &packmanifest.Manifest{
		Parameters: &packmanifest.Parameters{
			Provides: []packmanifest.ParameterContract{{ID: "x.probe", SchemaVersion: 1}},
			Requires: []packmanifest.ParameterContract{{ID: "x.req", SchemaVersion: 2}},
			Produces: []packmanifest.ParameterContract{{ID: "x.prod", SchemaVersion: 1}},
		},
	}
	projection := store.AdmissionProjection{
		Parameters: []supply.ParameterAdmission{
			{ID: "x.probe", SchemaVersion: 1, State: supply.ParameterStateAdmitted},
			{ID: "x.req", SchemaVersion: 2, State: supply.ParameterStateAdmitted},
			{ID: "x.prod", SchemaVersion: 1, State: supply.ParameterStateProposed},
		},
		Providers: map[string]string{
			supply.ProviderAdmissionKey("x.probe", 1, "ext.test", 1): supply.ProviderStateProposed,
		},
	}

	edges := assessPinEdges(manifest, projection, "ext.test", 1)
	if len(edges) != 3 {
		t.Fatalf("edges = %d, want 3", len(edges))
	}
	byID := map[string]extensionAdmissionEdge{}
	for _, edge := range edges {
		byID[edge.ParameterID] = edge
	}

	probe := byID["x.probe"]
	if probe.ParameterState != supply.ParameterStateAdmitted ||
		probe.ProviderState != supply.ProviderStateProposed || probe.Admitted {
		t.Fatalf("probe edge = %+v, want admitted parameter + proposed provider, not admitted", probe)
	}
	if got := edgeAdmissionState(probe); got != supply.ProviderStateProposed {
		t.Fatalf("probe effective state = %q, want proposed", got)
	}

	req := byID["x.req"]
	if !req.Admitted || req.ProviderState != "" {
		t.Fatalf("executor requires edge = %+v, want admitted without a provider state", req)
	}

	prod := byID["x.prod"]
	if prod.Admitted || prod.ParameterState != supply.ParameterStateProposed {
		t.Fatalf("produces edge = %+v, want proposed, not admitted", prod)
	}

	proposed, blocked := pinEdgeAdmission(manifest, projection, "ext.test", 1)
	if blocked || len(proposed) != 0 {
		t.Fatalf("pinEdgeAdmission blocked=%v proposed=%+v, want allowed (the executor requires edge is admitted)", blocked, proposed)
	}

	// All-proposed: a manifest with only non-admitted edges is refused.
	allProposed := &packmanifest.Manifest{
		Parameters: &packmanifest.Parameters{
			Provides: []packmanifest.ParameterContract{{ID: "x.probe", SchemaVersion: 1}},
		},
	}
	proposed, blocked = pinEdgeAdmission(allProposed, projection, "ext.test", 1)
	if !blocked || len(proposed) != 1 || proposed[0].ParameterID != "x.probe" ||
		proposed[0].State != supply.ProviderStateProposed {
		t.Fatalf("all-proposed manifest: blocked=%v proposed=%+v, want one proposed probe edge", blocked, proposed)
	}

	// Admitting the probe provider makes the full manifest pinnable; the
	// remaining proposed edge stays inert.
	projection.Providers[supply.ProviderAdmissionKey("x.probe", 1, "ext.test", 1)] = supply.ProviderStateAdmitted
	proposed, blocked = pinEdgeAdmission(manifest, projection, "ext.test", 1)
	if blocked || len(proposed) != 0 {
		t.Fatalf("after admitting the probe provider: blocked=%v proposed=%+v, want allowed", blocked, proposed)
	}
}

func TestAssessPinEdgesMissingRows(t *testing.T) {
	manifest := &packmanifest.Manifest{
		Parameters: &packmanifest.Parameters{
			Provides: []packmanifest.ParameterContract{{ID: "x.unknown", SchemaVersion: 1}},
		},
	}
	edges := assessPinEdges(manifest, store.AdmissionProjection{}, "ext.test", 1)
	if len(edges) != 1 {
		t.Fatalf("edges = %d, want 1", len(edges))
	}
	if edges[0].ParameterState != "missing" || edges[0].ProviderState != "missing" || edges[0].Admitted {
		t.Fatalf("missing edge = %+v, want parameter/provider missing and not admitted", edges[0])
	}
	if got := edgeAdmissionState(edges[0]); got != "missing" {
		t.Fatalf("missing effective state = %q, want missing", got)
	}
}

func TestAssessPinEdgesNoParameterBlock(t *testing.T) {
	edges := assessPinEdges(&packmanifest.Manifest{}, store.AdmissionProjection{}, "ext.test", 1)
	if len(edges) != 0 {
		t.Fatalf("edges = %+v, want none", edges)
	}
	if _, blocked := pinEdgeAdmission(&packmanifest.Manifest{}, store.AdmissionProjection{}, "ext.test", 1); blocked {
		t.Fatalf("a pack without parameter edges must not be blocked")
	}
}

func TestCatalogSeatOwner(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "alice, bob")
	cases := []struct {
		name string
		id   auth.Identity
		want bool
	}{
		{"admin", auth.Identity{Subject: "carol", Roles: []auth.Role{auth.RoleAdmin}}, true},
		{"seat member", auth.Identity{Subject: "alice", Roles: []auth.Role{auth.RolePublish}}, true},
		{"trimmed seat member", auth.Identity{Subject: "bob", Roles: []auth.Role{auth.RolePublish}}, true},
		{"publish non-member", auth.Identity{Subject: "dave", Roles: []auth.Role{auth.RolePublish}}, false},
		{"empty subject", auth.Identity{Subject: "", Roles: []auth.Role{auth.RolePublish}}, false},
	}
	for _, tc := range cases {
		if got := catalogSeatOwner(tc.id); got != tc.want {
			t.Errorf("%s: catalogSeatOwner = %v, want %v", tc.name, got, tc.want)
		}
	}
}
