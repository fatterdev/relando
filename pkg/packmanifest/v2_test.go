package packmanifest

import (
	"strings"
	"testing"
)

func probeManifest() *Manifest {
	return &Manifest{
		APIVersion:   APIVersionV2,
		ID:           "ext.demo.probe",
		Rev:          1,
		MinAgentAPI:  SupportedAgentAPIV2,
		Kind:         "probe",
		Capabilities: []string{"store_read"},
		Parameters: &Parameters{Provides: []ParameterContract{{
			ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version",
		}}},
		Probes: []Probe{{
			Parameter: "db.engine.version", Kind: "sql_query", EndpointKind: "sqlserver",
			Query:   "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
			Output:  &ProbeOutput{Column: 0, Type: "version"},
			Timeout: "10s", MaxBytes: 4096, MaxRows: 1,
			Capabilities: []string{"store_read"}, Placement: "host",
		}},
	}
}

func TestValidateV2ProbePack(t *testing.T) {
	m := probeManifest()
	if err := Validate(m); err != nil {
		t.Fatalf("valid probe pack rejected: %v", err)
	}
	if m.MinAgentAPI != SupportedAgentAPIV2 {
		t.Fatalf("MinAgentAPI = %d", m.MinAgentAPI)
	}
}

func TestValidateV2ProbeRejectsWriteCapability(t *testing.T) {
	m := probeManifest()
	m.Capabilities = []string{"store_read", "store_exec"}
	m.Probes[0].Capabilities = []string{"store_read", "store_exec"}
	err := Validate(m)
	if err == nil || (!strings.Contains(err.Error(), "not allowed for a read-only probe") && !strings.Contains(err.Error(), "probe pack capability")) {
		t.Fatalf("Validate = %v, want read-only capability rejection", err)
	}
}

func TestValidateV2ProbeRejectsProduces(t *testing.T) {
	m := probeManifest()
	m.Parameters.Produces = []ParameterContract{{ID: "sql.shared", SchemaVersion: 1}}
	err := Validate(m)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("Validate = %v, want probe produces rejection", err)
	}
}

func TestValidateV2ProbeRejectsWriteQuery(t *testing.T) {
	m := probeManifest()
	m.Probes[0].Query = "DELETE FROM t"
	err := Validate(m)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("Validate = %v, want read-only query rejection", err)
	}
}

func TestValidateV2ProbeRejectsOutputTypeMismatch(t *testing.T) {
	m := probeManifest()
	m.Probes[0].Output.Type = "integer"
	err := Validate(m)
	if err == nil || !strings.Contains(err.Error(), "does not match provides type") {
		t.Fatalf("Validate = %v, want output type mismatch", err)
	}
}

func TestValidateV2ExecutorPack(t *testing.T) {
	m := &Manifest{
		APIVersion:   APIVersionV2,
		ID:           "ext.demo.track",
		Rev:          1,
		MinAgentAPI:  SupportedAgentAPIV2,
		Kind:         "executor",
		Capabilities: []string{"store_exec"},
		Executors: []ExecutorEntry{{
			ID: "ext.demo.track:engine", Module: "engines/engine.json",
		}},
		Parameters: &Parameters{
			Requires: []ParameterContract{
				{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}},
				{ID: "sql.shared", SchemaVersion: 1},
			},
			Produces: []ParameterContract{{ID: "sql.shared", SchemaVersion: 1}},
		},
	}
	if err := Validate(m); err != nil {
		t.Fatalf("valid executor pack rejected: %v", err)
	}
}

func TestValidateV2RejectsHybridAndMissingKind(t *testing.T) {
	m := probeManifest()
	m.Kind = "hybrid"
	if err := Validate(m); err == nil || !strings.Contains(err.Error(), "hybrid") {
		t.Fatalf("Validate = %v, want hybrid rejection", err)
	}
	m = probeManifest()
	m.Kind = ""
	if err := Validate(m); err == nil || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("Validate = %v, want missing kind rejection", err)
	}
}

func TestValidateV2ExecutorRejectsProvides(t *testing.T) {
	m := &Manifest{
		APIVersion: APIVersionV2, ID: "ext.demo.track", Rev: 1,
		MinAgentAPI: SupportedAgentAPIV2, Kind: "executor",
		Executors: []ExecutorEntry{{ID: "ext.demo.track:engine", Module: "engines/engine.json"}},
		Parameters: &Parameters{
			Provides: []ParameterContract{{ID: "db.engine.version", SchemaVersion: 1}},
		},
	}
	if err := Validate(m); err == nil || !strings.Contains(err.Error(), "must not declare parameters.provides") {
		t.Fatalf("Validate = %v, want executor provides rejection", err)
	}
}

func TestV1RejectsV2Sections(t *testing.T) {
	m := probeManifest()
	m.APIVersion = APIVersion
	m.MinAgentAPI = SupportedAgentAPI
	if err := Validate(m); err == nil || !strings.Contains(err.Error(), "require apiVersion") {
		t.Fatalf("Validate = %v, want v2-section rejection on v1", err)
	}
}
