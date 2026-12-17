package httpserver

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

func TestValidateObservationRejectsNonObservedAndUnadmittedProvider(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	gate := probeProviderGate{allowed: map[string]map[string]struct{}{
		"ext.demo.probe@1": {"db.engine.version": {}},
	}}
	base := supply.Observation{
		ParameterID: "db.engine.version", EndpointID: "ep1", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: now, Status: supply.StatusOK,
		ProviderRef: "ext.demo.probe@1",
	}
	if code, detail := validateObservation(catalog, nil, gate, base, now); code != "" {
		t.Fatalf("valid observation rejected: %s %s", code, detail)
	}

	writeAuthority := base
	writeAuthority.ParameterID = "sql.shared"
	writeAuthority.EndpointID = ""
	writeAuthority.Value = 52
	if code, _ := validateObservation(catalog, nil, gate, writeAuthority, now); code != "write-authority" {
		t.Fatalf("sql.shared code = %q, want write-authority", code)
	}

	foreign := base
	foreign.ProviderRef = "ext.other@9"
	if code, _ := validateObservation(catalog, nil, gate, foreign, now); code != supply.ReasonProviderNotAdmitted {
		t.Fatalf("foreign provider code = %q, want provider-not-admitted", code)
	}

	// A projected revoked edge is provider-revoked, not the generic reason.
	revokedGate := probeProviderGate{
		allowed: map[string]map[string]struct{}{},
		states: map[string]string{
			supply.ProviderAdmissionKey("db.engine.version", 1, "ext.demo.probe", 1): supply.ProviderStateRevoked,
		},
	}
	if code, _ := validateObservation(catalog, nil, revokedGate, base, now); code != supply.ReasonProviderRevoked {
		t.Fatalf("revoked provider code = %q, want provider-revoked", code)
	}

	badValue := base
	badValue.Value = "not-a-version"
	if code, _ := validateObservation(catalog, nil, gate, badValue, now); code != "value-invalid" {
		t.Fatalf("bad value code = %q, want value-invalid", code)
	}
}

// TestValidateObservationAdmissionStates proves the parameter projection gates
// an observation before the catalog shape checks: retired and pending contracts
// are rejected with their precise reason, while a pinned deprecated version is
// accepted for diagnosis (C5 M4 decision 5).
func TestValidateObservationAdmissionStates(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	gate := probeProviderGate{allowed: map[string]map[string]struct{}{
		"ext.demo.probe@1": {"db.engine.version": {}},
	}}
	base := supply.Observation{
		ParameterID: "db.engine.version", EndpointID: "ep1", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: now, Status: supply.StatusOK,
		ProviderRef: "ext.demo.probe@1",
	}
	for _, tc := range []struct {
		name     string
		view     *supply.AdmissionView
		wantCode string
	}{
		{
			name: "retired",
			view: &supply.AdmissionView{Parameters: []supply.ParameterAdmission{
				{ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateRetired},
			}},
			wantCode: supply.ReasonParameterRetired,
		},
		{
			name: "proposed",
			view: &supply.AdmissionView{Parameters: []supply.ParameterAdmission{
				{ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateProposed},
			}},
			wantCode: supply.ReasonParameterNotAdmitted,
		},
		{
			name: "deprecated",
			view: &supply.AdmissionView{Parameters: []supply.ParameterAdmission{
				{ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateDeprecated},
			}},
			wantCode: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, detail := validateObservation(catalog, tc.view, gate, base, now); code != tc.wantCode {
				t.Fatalf("code = %q (%s), want %q", code, detail, tc.wantCode)
			}
		})
	}
}

func TestFilteredObservationMap(t *testing.T) {
	key := supply.ObservationKey("db.engine.version", "ep1")
	allowed := map[string]supply.ProviderIdentity{
		key: {ProviderRef: "ext.probe.a@1"},
	}
	obsA := supply.Observation{ParameterID: "db.engine.version", EndpointID: "ep1", ProviderRef: "ext.probe.a@1"}
	obsB := supply.Observation{ParameterID: "db.engine.version", EndpointID: "ep1", ProviderRef: "ext.probe.b@1"}
	out := filteredObservationMap([]supply.Observation{obsA, obsB}, allowed)
	if len(out) != 1 || out[key].ProviderRef != "ext.probe.a@1" {
		t.Fatalf("filtered map = %+v, want only provider A", out)
	}
}
