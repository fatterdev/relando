package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func TestValidatePackContracts(t *testing.T) {
	probe := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1, Kind: "probe",
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version",
		}}},
	}
	if err := validatePackContracts(probe); err != nil {
		t.Fatalf("valid probe contract rejected: %v", err)
	}
	badProbe := probe
	badProbe.Parameters = &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
		ID: "missing.parameter", SchemaVersion: 1,
	}}}
	if err := validatePackContracts(badProbe); err == nil {
		t.Fatal("unknown provides parameter must be rejected")
	}

	executor := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.track", Rev: 1, Kind: "executor",
		Parameters: &packmanifest.Parameters{
			Requires: []packmanifest.ParameterContract{
				{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}},
				{ID: "sql.shared", SchemaVersion: 1},
			},
			Produces: []packmanifest.ParameterContract{{ID: "sql.shared", SchemaVersion: 1}},
		},
	}
	if err := validatePackContracts(executor); err != nil {
		t.Fatalf("valid executor contract rejected: %v", err)
	}
	badExecutor := executor
	badExecutor.Parameters = &packmanifest.Parameters{
		Produces: []packmanifest.ParameterContract{{ID: "db.engine.version", SchemaVersion: 1}},
	}
	err := validatePackContracts(badExecutor)
	if err == nil || !strings.Contains(err.Error(), "writeAuthority") {
		t.Fatalf("probe-only produces = %v, want writeAuthority rejection", err)
	}
	badRequires := executor
	badRequires.Parameters = &packmanifest.Parameters{
		Requires: []packmanifest.ParameterContract{{ID: "missing.parameter", SchemaVersion: 1}},
	}
	if err := validatePackContracts(badRequires); err == nil {
		t.Fatal("unknown requires parameter must be rejected")
	}
}

func TestValidatePackContractsProbeScope(t *testing.T) {
	base := func(parameter string, endpointKinds []string, probe packmanifest.Probe) packmanifest.Manifest {
		return packmanifest.Manifest{
			APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1, Kind: "probe",
			Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
				ID: parameter, SchemaVersion: 1, EndpointKinds: endpointKinds, Type: "version",
			}}},
			Probes: []packmanifest.Probe{probe},
		}
	}
	valid := base("db.engine.version", []string{"sqlserver"}, packmanifest.Probe{
		Parameter: "db.engine.version", Kind: "sql_query", EndpointKind: "sqlserver",
		Query:        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
		Output:       &packmanifest.ProbeOutput{Column: 0, Type: "version"},
		Capabilities: []string{"store_read"},
	})
	if err := validatePackContracts(valid); err != nil {
		t.Fatalf("valid endpoint probe rejected: %v", err)
	}

	hostScoped := base("db.engine.version", []string{"sqlserver"}, packmanifest.Probe{
		Parameter: "db.engine.version", Kind: "file_read", Path: "/etc/version.txt",
		Output:       &packmanifest.ProbeOutput{Selector: "text", Type: "version"},
		Capabilities: []string{"fs_read"},
	})
	if err := validatePackContracts(hostScoped); err == nil || !strings.Contains(err.Error(), "sql_query") {
		t.Fatalf("host-scoped probe for endpoint parameter = %v, want kind rejection", err)
	}

	endpointless := base("db.engine.version", []string{"sqlserver"}, packmanifest.Probe{
		Parameter: "db.engine.version", Kind: "sql_query",
		Query:        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
		Output:       &packmanifest.ProbeOutput{Column: 0, Type: "version"},
		Capabilities: []string{"store_read"},
	})
	if err := validatePackContracts(endpointless); err == nil || !strings.Contains(err.Error(), "endpointKind") {
		t.Fatalf("endpoint-less probe = %v, want endpointKind rejection", err)
	}

	host := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1, Kind: "probe",
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "os.build", SchemaVersion: 1, Type: "string",
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: "wmi_query",
			Query:        "SELECT Version FROM Win32_OperatingSystem",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			Capabilities: []string{"os_read"},
		}},
	}
	if err := validatePackContracts(host); err != nil {
		t.Fatalf("valid host probe rejected: %v", err)
	}
	host.Probes[0].EndpointKind = "sqlserver"
	if err := validatePackContracts(host); err == nil || !strings.Contains(err.Error(), "host-scoped") {
		t.Fatalf("endpointKind on host parameter = %v, want scope rejection", err)
	}
	host.Probes[0].EndpointKind = ""
	host.Probes[0].Kind = packmanifest.ProbeKindSQLQuery
	if err := validatePackContracts(host); err == nil || !strings.Contains(err.Error(), "sql_query") {
		t.Fatalf("sql_query on host parameter = %v, want kind rejection", err)
	}

	badType := valid
	badType.Probes = []packmanifest.Probe{valid.Probes[0]}
	badType.Probes[0].Output = &packmanifest.ProbeOutput{Column: 0, Type: "integer"}
	if err := validatePackContracts(badType); err == nil || !strings.Contains(err.Error(), "catalog type") {
		t.Fatalf("output type mismatch = %v, want catalog type rejection", err)
	}

	derived := valid
	derived.Parameters = &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
		ID: "sql.shared", SchemaVersion: 1, Type: "integer",
	}}}
	derived.Probes = []packmanifest.Probe{{
		Parameter: "sql.shared", Kind: "file_read", Path: "/etc/counter",
		Output:       &packmanifest.ProbeOutput{Selector: "text", Type: "integer"},
		Capabilities: []string{"fs_read"},
	}}
	if err := validatePackContracts(derived); err == nil || !strings.Contains(err.Error(), "observed/probe-only") {
		t.Fatalf("derived parameter probe = %v, want observed/probe-only rejection", err)
	}
}

// TestC5BaselinePublishOutcomes is the C5 M0.4 golden: it records the exact
// accept/reject outcome and error string of the publish gates that M2/M3/M4
// will rewire to the control-plane catalog. The catalog-entry and release rows
// mirror the validation sequence in store.PublishCatalog/CreateReleaseFull and
// the preview handlers; the DB-bound steps (executor-ref lookup, collision
// check) stay covered by the integration suite.
func TestC5BaselinePublishOutcomes(t *testing.T) {
	validProbe := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1, Kind: "probe",
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version",
		}}},
	}
	validExecutor := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.track", Rev: 1, Kind: "executor",
		Parameters: &packmanifest.Parameters{
			Requires: []packmanifest.ParameterContract{{ID: "sql.shared", SchemaVersion: 1}},
			Produces: []packmanifest.ParameterContract{{ID: "sql.shared", SchemaVersion: 1}},
		},
	}

	// validateCatalogEntry mirrors the pure part of store.PublishCatalog.
	validateCatalogEntry := func(row struct {
		when, requires, advances string
		offer, start             string
	}) error {
		if err := matcher.ValidateOfferMode(row.offer); err != nil {
			return err
		}
		if err := matcher.ValidateStartMode(row.start); err != nil {
			return err
		}
		if err := matcher.ValidatePredicate(json.RawMessage(row.when)); err != nil {
			return fmt.Errorf("whenDoc: %w", err)
		}
		if row.requires != "" && row.requires != "null" {
			if err := matcher.ValidatePredicate(json.RawMessage(row.requires)); err != nil {
				return fmt.Errorf("requiresDoc: %w", err)
			}
		}
		if row.advances != "" && row.advances != "null" {
			var advances map[string]any
			if err := json.Unmarshal([]byte(row.advances), &advances); err != nil {
				return fmt.Errorf("advancesDoc: %w", err)
			}
			catalog, err := paramcatalog.Load()
			if err != nil {
				return fmt.Errorf("advancesDoc: %w", err)
			}
			for dim := range advances {
				if err := catalog.ValidateAdvanceDim(dim); err != nil {
					return fmt.Errorf("advancesDoc: %w", err)
				}
			}
		}
		return nil
	}
	entry := func(when, requires, advances, offer, start string) error {
		return validateCatalogEntry(struct {
			when, requires, advances string
			offer, start             string
		}{when, requires, advances, offer, start})
	}

	validateRelease := func(label, policyDoc string, predicates []string) error {
		if strings.TrimSpace(label) == "" {
			return fmt.Errorf("label is required")
		}
		if _, err := policy.ValidateReleasePolicy(json.RawMessage(policyDoc)); err != nil {
			return err
		}
		for _, raw := range predicates {
			if err := matcher.ValidatePredicate(json.RawMessage(raw)); err != nil {
				return fmt.Errorf("requirement predicateDoc: %w", err)
			}
		}
		return nil
	}

	cases := []struct {
		name    string
		run     func() error
		wantErr string
	}{
		{"pack valid probe", func() error { return validatePackContracts(validProbe) }, ""},
		{"pack valid executor", func() error { return validatePackContracts(validExecutor) }, ""},
		{"pack missing provides", func() error {
			m := validProbe
			m.Parameters = nil
			return validatePackContracts(m)
		}, "pack manifest ext.demo.probe: v2 pack has no parameters block (fail-closed)"},
		{"pack unknown provides dim", func() error {
			m := validProbe
			m.Parameters = &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
				ID: "missing.parameter", SchemaVersion: 1,
			}}}
			return validatePackContracts(m)
		}, `pack manifest ext.demo.probe: provides[0] "missing.parameter"@1 is not in the catalog and cannot be proposed: missing cardinality, freshness, scope, sensitivity, type, writeAuthority`},
		{"pack host-scoped sql_query", func() error {
			m := validProbe
			m.Parameters = &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
				ID: "os.build", SchemaVersion: 1, Type: "string",
			}}}
			m.Probes = []packmanifest.Probe{{
				Parameter: "os.build", Kind: packmanifest.ProbeKindSQLQuery,
				Query: "SELECT 1", Output: &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			}}
			return validatePackContracts(m)
		}, `pack manifest ext.demo.probe: probes[0]: host-scoped parameter "os.build" cannot use the sql_query kind`},
		{"pack endpoint-scoped without endpointKind", func() error {
			m := validProbe
			m.Probes = []packmanifest.Probe{{
				Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery,
				Query: "SELECT 1", Output: &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			}}
			return validatePackContracts(m)
		}, `pack manifest ext.demo.probe: probes[0]: endpointKind required for endpoint-scoped parameter "db.engine.version"`},
		{"pack derived parameter as a probe", func() error {
			m := validProbe
			m.Parameters = &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
				ID: "sql.shared", SchemaVersion: 1, Type: "integer",
			}}}
			m.Probes = []packmanifest.Probe{{
				Parameter: "sql.shared", Kind: packmanifest.ProbeKindFileRead, Path: "/etc/counter",
				Output: &packmanifest.ProbeOutput{Selector: "text", Type: "integer"},
			}}
			return validatePackContracts(m)
		}, `pack manifest ext.demo.probe: probes[0]: parameter "sql.shared" is not observed/probe-only (fail-closed)`},
		{"entry valid", func() error {
			return entry(`{"all":[{"dim":"sql.shared","op":"eq","value":51}]}`, `{}`, `{"sql.shared":52}`, "always", "unattended")
		}, ""},
		{"entry unknown dim", func() error {
			return entry(`{"all":[{"dim":"missing.parameter","op":"eq","value":1}]}`, "", "", "always", "unattended")
		}, `whenDoc: unknown dim "missing.parameter" (fail-closed)`},
		{"entry unknown op", func() error {
			return entry(`{"all":[{"dim":"sql.shared","op":"between","value":[1,2]}]}`, "", "", "always", "unattended")
		}, `whenDoc: unknown op "between" (fail-closed)`},
		{"entry unknown offer", func() error {
			return entry(`{"all":[{"dim":"sql.shared","op":"eq","value":1}]}`, "", "", "sometimes", "unattended")
		}, `unknown offerMode "sometimes" (fail-closed)`},
		{"entry unknown start", func() error {
			return entry(`{"all":[{"dim":"sql.shared","op":"eq","value":1}]}`, "", "", "always", "mystery_mode")
		}, `unknown startMode "mystery_mode" (fail-closed)`},
		{"entry unknown advances dim", func() error {
			return entry(`{"all":[{"dim":"sql.shared","op":"eq","value":1}]}`, "", `{"mystery":1}`, "always", "unattended")
		}, `advancesDoc: advances dim "mystery" is not in the catalog or legacy vocabulary (fail-closed)`},
		{"release valid", func() error {
			return validateRelease("r1", `{"canaryPercent":50,"fleetCap":10}`, []string{`{"dim":"sql.shared","op":"eq","value":51}`})
		}, ""},
		{"release empty label", func() error {
			return validateRelease(" ", `{}`, nil)
		}, "label is required"},
		{"release bad canary", func() error {
			return validateRelease("r1", `{"canaryPercent":0}`, nil)
		}, "policyDoc.canaryPercent must be between 1 and 100 (got 0)"},
		{"release unknown requirement dim", func() error {
			return validateRelease("r1", `{}`, []string{`{"dim":"missing.parameter","op":"eq","value":1}`})
		}, `requirement predicateDoc: unknown dim "missing.parameter" (fail-closed)`},
	}

	for _, tc := range cases {
		err := tc.run()
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != tc.wantErr {
			t.Errorf("%s: got error %q, want %q", tc.name, got, tc.wantErr)
		}
	}
}

// pinnedProbeCatalog is a multi-version document: db.engine.version@1 is
// deprecated (type version, endpointKinds [sqlserver]), @2 is active (type
// string, endpointKinds [postgres]). A probe that pins v1 must be cross-checked
// against v1, never against the active version (C5/M2).
const pinnedProbeCatalog = `{"schemaVersion":1,"parameters":[
 {"id":"db.engine.version","displayName":"SQL engine version","description":"test","schemaVersion":1,
  "type":"version","cardinality":"one","scope":"endpoint","endpointKinds":["sqlserver"],"kind":"observed",
  "sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":"deprecated",
  "replacedBy":2,"writeAuthority":"probe-only"},
 {"id":"db.engine.version","displayName":"SQL engine version","description":"test","schemaVersion":2,
  "type":"string","cardinality":"one","scope":"endpoint","endpointKinds":["postgres"],"kind":"observed",
  "sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":"active",
  "writeAuthority":"probe-only"}
],"legacyDims":[],"aliases":[]}`

// TestValidateProbeScopesPinnedVersion proves validateProbeScopes resolves the
// probe contract at the provides schemaVersion: the deprecated v1's type is
// accepted and the active v2's type is rejected. An active-version lookup would
// invert both outcomes.
func TestValidateProbeScopesPinnedVersion(t *testing.T) {
	catalog, err := paramcatalog.Parse([]byte(pinnedProbeCatalog))
	if err != nil {
		t.Fatalf("parse pinned-version catalog: %v", err)
	}
	probe := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.test.pinned", Rev: 1, Kind: "probe",
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"},
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery,
			EndpointKind: "sqlserver", Query: "SELECT 1",
			Output: &packmanifest.ProbeOutput{Column: 0, Type: "version"},
		}},
	}
	if err := validatePackContractsWithCatalog(probe, catalog); err != nil {
		t.Fatalf("the pinned v1 contract's type must be accepted: %v", err)
	}

	// The active v2 declares type string; the pinned v1 declares version. The
	// provides edge carries no type, so ValidateProvides cannot reject this:
	// only the pinned-contract cross-check in validateProbeScopes can, and it
	// must reject the active version's type.
	probe.Probes[0].Output.Type = "string"
	err = validatePackContractsWithCatalog(probe, catalog)
	if err == nil {
		t.Fatal("the active version's type must not satisfy a pinned deprecated contract")
	}
	if !strings.Contains(err.Error(), "does not match catalog type") {
		t.Fatalf("error = %q, want the pinned-contract type rejection", err)
	}
}

// admissionProjection is a test projection with the given contract rows. A
// non-nil (possibly empty) Parameters slice means "the projection is present":
// an absent row fails closed for an executor edge.
func admissionProjection(rows ...supply.ParameterAdmission) store.AdmissionProjection {
	return store.AdmissionProjection{
		Parameters: append([]supply.ParameterAdmission{}, rows...),
		Retired:    map[string]struct{}{},
		Providers:  map[string]string{},
	}
}

// proposedProbeManifest is a probe pack whose provides edge carries the full
// proposal shape for an unknown parameter.
func proposedProbeManifest() packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.test.proposal", Rev: 1, Kind: "probe",
		Capabilities: []string{"tool_run"},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "test.m4.agent.build", SchemaVersion: 1, Type: "string",
			Scope: "host", Cardinality: "one", Sensitivity: "internal",
			Freshness: "1h", WriteAuthority: "probe-only",
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "test.m4.agent.build", Kind: packmanifest.ProbeKindCommand, Tool: "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			Capabilities: []string{"tool_run"},
		}},
	}
}

// TestPackContractOutcomeProposal is the pure half of A1: an unknown provides
// edge with the semantic fields yields one contract proposal and one proposed
// provider edge, and the proposal is a valid observed contract.
func TestPackContractOutcomeProposal(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	outcome, err := validatePackContractsForPublish(proposedProbeManifest(), catalog, admissionProjection(), "lab:publish")
	if err != nil {
		t.Fatalf("a fully specified proposal must be accepted: %v", err)
	}
	if len(outcome.Proposals) != 1 {
		t.Fatalf("proposals = %d, want 1", len(outcome.Proposals))
	}
	proposal := outcome.Proposals[0]
	contract := proposal.Contract
	if contract.ID != "test.m4.agent.build" || contract.SchemaVersion != 1 {
		t.Fatalf("proposal contract = %s@%d", contract.ID, contract.SchemaVersion)
	}
	if contract.Kind != paramcatalog.KindObserved || contract.Owner != "seat:catalog-owner" ||
		contract.Lifecycle != paramcatalog.LifecycleActive || contract.DisplayName != contract.ID {
		t.Fatalf("proposal contract shape = %+v", contract)
	}
	if contract.Description != "Proposed by pack ext.test.proposal@1" {
		t.Fatalf("proposal description = %q", contract.Description)
	}
	if proposal.ProposerKind != store.ProposerKindPack || proposal.PackID != "ext.test.proposal" ||
		proposal.PackRev != 1 || proposal.Actor != "lab:publish" || proposal.Justification != "pack publish" {
		t.Fatalf("proposal provenance = %+v", proposal)
	}
	if err := paramcatalog.ValidateParameter(contract); err != nil {
		t.Fatalf("the proposal is not a valid contract: %v", err)
	}

	if len(outcome.ProviderEdges) != 1 {
		t.Fatalf("provider edges = %d, want 1", len(outcome.ProviderEdges))
	}
	edge := outcome.ProviderEdges[0]
	if edge.ParameterID != contract.ID || edge.SchemaVersion != 1 || edge.PackID != "ext.test.proposal" || edge.Rev != 1 {
		t.Fatalf("provider edge = %+v", edge)
	}
	if edge.RiskClass != "high" || len(edge.Capabilities) != 1 || edge.Capabilities[0] != "tool_run" {
		t.Fatalf("provider edge risk surface = %+v", edge)
	}
	if len(outcome.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", outcome.Warnings)
	}
}

// TestPackContractOutcomeMissingFields: a proposal without the semantic fields
// is a 422 contract-invalid naming every missing field.
func TestPackContractOutcomeMissingFields(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	m := proposedProbeManifest()
	m.Parameters.Provides[0].Scope = ""
	m.Parameters.Provides[0].Freshness = ""
	outcome, err := validatePackContractsForPublish(m, catalog, admissionProjection(), "lab:publish")
	if err == nil {
		t.Fatalf("an incomplete proposal was accepted: %+v", outcome)
	}
	var contractErr *packContractError
	if !errors.As(err, &contractErr) {
		t.Fatalf("error = %v, want a structured packContractError", err)
	}
	if contractErr.Code != "contract-invalid" || contractErr.ParameterID != "test.m4.agent.build" {
		t.Fatalf("refusal = %+v", contractErr)
	}
	if got := strings.Join(contractErr.MissingFields, ","); got != "freshness,scope" {
		t.Fatalf("missing fields = %q, want freshness,scope", got)
	}
	if len(outcome.Proposals) != 0 || len(outcome.ProviderEdges) != 0 {
		t.Fatalf("a rejected proposal wrote %+v", outcome)
	}
}

// TestPackContractOutcomeAdmissionReasons is M4.7 at the pack gate: a probe
// provides edge and an executor requires edge name the precise admission
// reason, and a proposed/absent executor edge fails closed.
func TestPackContractOutcomeAdmissionReasons(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	probe := func() packmanifest.Manifest {
		return packmanifest.Manifest{
			APIVersion: packmanifest.APIVersionV2, ID: "ext.test.reasons", Rev: 1, Kind: "probe",
			Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
				ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version",
			}}},
			Probes: []packmanifest.Probe{{
				Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery, EndpointKind: "sqlserver",
				Query: "SELECT 1", Output: &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			}},
		}
	}
	executor := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.test.exec", Rev: 1, Kind: "executor",
		Executors: []packmanifest.ExecutorEntry{{ID: "ext.test.exec:engine", Module: "engines/engine.wasm"}},
		Parameters: &packmanifest.Parameters{
			Requires: []packmanifest.ParameterContract{{ID: "db.engine.version", SchemaVersion: 1}},
		},
	}
	refusal := func(m packmanifest.Manifest, projection store.AdmissionProjection) *packContractError {
		t.Helper()
		_, err := validatePackContractsForPublish(m, catalog, projection, "lab:publish")
		if err == nil {
			t.Fatalf("%s@%d: expected a refusal", m.ID, m.Rev)
		}
		var contractErr *packContractError
		if !errors.As(err, &contractErr) {
			t.Fatalf("%s: error = %v, want a structured packContractError", m.ID, err)
		}
		return contractErr
	}

	deprecated := admissionProjection(supply.ParameterAdmission{
		ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateDeprecated, ReplacedBy: 2,
	})
	if block := refusal(probe(), deprecated); block.Code != supply.ReasonParameterDeprecated || block.ReplacedBy != 2 {
		t.Fatalf("probe deprecated = %+v, want parameter-deprecated/2", block)
	}
	if block := refusal(executor, deprecated); block.Code != supply.ReasonParameterDeprecated || block.ReplacedBy != 2 {
		t.Fatalf("executor deprecated = %+v, want parameter-deprecated/2", block)
	}

	retired := admissionProjection(supply.ParameterAdmission{
		ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateRetired,
	})
	if block := refusal(probe(), retired); block.Code != supply.ReasonParameterRetired {
		t.Fatalf("probe retired = %+v, want parameter-retired", block)
	}
	if block := refusal(executor, retired); block.Code != supply.ReasonParameterRetired {
		t.Fatalf("executor retired = %+v, want parameter-retired", block)
	}

	proposed := admissionProjection(supply.ParameterAdmission{
		ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateProposed,
	})
	if block := refusal(probe(), proposed); block.Code != supply.ReasonParameterNotAdmitted {
		t.Fatalf("probe proposed = %+v, want parameter-not-admitted", block)
	}
	if block := refusal(executor, proposed); block.Code != supply.ReasonParameterNotAdmitted {
		t.Fatalf("executor proposed = %+v, want parameter-not-admitted", block)
	}

	// A present projection with no row for the contract fails an executor edge
	// closed; the same edge on the zero projection keeps the pre-M4 behavior.
	if block := refusal(executor, admissionProjection()); block.Code != supply.ReasonParameterNotAdmitted {
		t.Fatalf("executor absent = %+v, want parameter-not-admitted", block)
	}
	if _, err := validatePackContractsForPublish(executor, catalog, store.AdmissionProjection{}, "lab:publish"); err != nil {
		t.Fatalf("the catalog-only wrapper must keep the pre-M4 behavior: %v", err)
	}

	// An admitted contract is accepted for both kinds.
	admitted := admissionProjection(supply.ParameterAdmission{
		ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateAdmitted,
	})
	if _, err := validatePackContractsForPublish(probe(), catalog, admitted, "lab:publish"); err != nil {
		t.Fatalf("admitted probe edge rejected: %v", err)
	}
	if _, err := validatePackContractsForPublish(executor, catalog, admitted, "lab:publish"); err != nil {
		t.Fatalf("admitted executor edge rejected: %v", err)
	}
}

// TestPackContractOutcomeExistingContract: a probe edge to an already admitted
// catalogued contract yields no contract proposal but still a proposed provider
// edge (a signed pack is not an admitted provider), and a semantic field that
// disagrees with the catalog is a warning, never a contract change.
func TestPackContractOutcomeExistingContract(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	projection := admissionProjection(supply.ParameterAdmission{
		ID: "db.engine.version", SchemaVersion: 1, State: supply.ParameterStateAdmitted,
	})
	m := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.test.existing", Rev: 1, Kind: "probe",
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"},
			Type: "version", Scope: "host", // the catalog scope wins: warning only
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery, EndpointKind: "sqlserver",
			Query: "SELECT 1", Output: &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			Capabilities: []string{"store_read"},
		}},
	}
	outcome, err := validatePackContractsForPublish(m, catalog, projection, "lab:publish")
	if err != nil {
		t.Fatalf("an admitted catalog contract must be accepted: %v", err)
	}
	if len(outcome.Proposals) != 0 {
		t.Fatalf("an existing contract must not be re-proposed: %+v", outcome.Proposals)
	}
	if len(outcome.ProviderEdges) != 1 {
		t.Fatalf("provider edges = %d, want 1", len(outcome.ProviderEdges))
	}
	if outcome.ProviderEdges[0].RiskClass != "low" || outcome.ProviderEdges[0].Capabilities[0] != "store_read" {
		t.Fatalf("provider edge = %+v", outcome.ProviderEdges[0])
	}
	if len(outcome.Warnings) != 1 || !strings.Contains(outcome.Warnings[0], "the catalog wins") {
		t.Fatalf("warnings = %v, want one catalog-wins warning", outcome.Warnings)
	}
}
