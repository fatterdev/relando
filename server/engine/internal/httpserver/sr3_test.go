package httpserver

// SR3 control-plane tests: pack proposals carry the optional v2 fields, the
// observation ingress enforces v2 values with no silent fallback, and the
// OpenAPI source and the generated Portal types stay in sync. The plan is
// docs/superpowers/plans/2026-12-16-parameter-catalog-semantic-contract-v2.md.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// v2ProbeManifest is a probe pack whose unknown provides edge carries the v2
// semantic fields (constraints, unit) and the v2 metadata (conceptRefs,
// examples).
func v2ProbeManifest() packmanifest.Manifest {
	min, max := int64(0), int64(100)
	return packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersionV2,
		ID:           "ext.test.sr3.v2",
		Rev:          1,
		Kind:         "probe",
		Capabilities: []string{"fs_read"},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "test.sr3.v2.counter", SchemaVersion: 1, Type: "integer",
			Scope: "host", Cardinality: "one", Sensitivity: "internal",
			Freshness: "1h", WriteAuthority: "probe-only",
			DigestVersion: paramcatalog.DigestVersionV2,
			Constraints:   &paramcatalog.Constraints{Min: &min, Max: &max},
			Unit:          "By",
			ConceptRefs:   []paramcatalog.ConceptRef{{System: "sr3", ID: "counter"}},
			Examples:      []any{0, 42},
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "test.sr3.v2.counter", Kind: packmanifest.ProbeKindFileRead,
			Path: "/etc/counter", Output: &packmanifest.ProbeOutput{Selector: "text", Type: "integer"},
			Capabilities: []string{"fs_read"},
		}},
	}
}

// TestV2Proposal is SR3.2: a pack proposal with constraints/unit is mapped to a
// v2 contract proposal, an invalid v2 proposal is a named 422, a v2 semantic
// field without digestVersion 2 names the missing field, and a v1 proposal is
// unchanged.
func TestV2Proposal(t *testing.T) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	outcome, err := validatePackContractsForPublish(v2ProbeManifest(), catalog, admissionProjection(), "lab:publish")
	if err != nil {
		t.Fatalf("a v2 pack proposal must be accepted: %v", err)
	}
	if len(outcome.Proposals) != 1 || len(outcome.ProviderEdges) != 1 {
		t.Fatalf("outcome = %d proposals / %d edges, want 1/1", len(outcome.Proposals), len(outcome.ProviderEdges))
	}
	contract := outcome.Proposals[0].Contract
	if contract.DigestVersion != paramcatalog.DigestVersionV2 {
		t.Fatalf("proposal digestVersion = %d, want 2", contract.DigestVersion)
	}
	if contract.Constraints == nil || *contract.Constraints.Min != 0 || *contract.Constraints.Max != 100 {
		t.Fatalf("proposal constraints = %+v", contract.Constraints)
	}
	if contract.Unit != "By" || len(contract.ConceptRefs) != 1 || len(contract.Examples) != 2 {
		t.Fatalf("proposal v2 fields = %+v", contract)
	}
	if err := paramcatalog.ValidateParameter(contract); err != nil {
		t.Fatalf("the v2 proposal is not a valid contract: %v", err)
	}
	if got := paramcatalog.ContractDigest(contract); len(got) != 64 {
		t.Fatalf("v2 proposal contract digest = %q, want 64 hex chars", got)
	}

	// An invalid v2 value rule is a structured 422 that names the field.
	badUnit := v2ProbeManifest()
	badUnit.Parameters.Provides[0].Unit = "sec"
	_, err = validatePackContractsForPublish(badUnit, catalog, admissionProjection(), "lab:publish")
	var contractErr *packContractError
	if !errors.As(err, &contractErr) || contractErr.Code != "contract-invalid" ||
		!strings.Contains(contractErr.Detail, "not a known UCUM code") {
		t.Fatalf("unknown unit error = %v, want contract-invalid/unit-unknown", err)
	}

	// A v2 semantic field without digestVersion 2 names the missing field.
	missingDigest := v2ProbeManifest()
	missingDigest.Parameters.Provides[0].DigestVersion = 0
	_, err = validatePackContractsForPublish(missingDigest, catalog, admissionProjection(), "lab:publish")
	if !errors.As(err, &contractErr) || contractErr.Code != "contract-invalid" ||
		strings.Join(contractErr.MissingFields, ",") != "digestVersion" {
		t.Fatalf("missing digestVersion error = %v, want contract-invalid/missing digestVersion", err)
	}

	// A v1 proposal is unchanged: no digestVersion and no v2 fields.
	v1Outcome, err := validatePackContractsForPublish(proposedProbeManifest(), catalog, admissionProjection(), "lab:publish")
	if err != nil {
		t.Fatalf("a v1 pack proposal must still be accepted: %v", err)
	}
	v1Contract := v1Outcome.Proposals[0].Contract
	if v1Contract.DigestVersion != 0 || v1Contract.Constraints != nil || v1Contract.Unit != "" ||
		v1Contract.ConceptRefs != nil || v1Contract.Examples != nil {
		t.Fatalf("v1 proposal gained v2 fields: %+v", v1Contract)
	}
	if len(paramcatalog.ContractDigest(v1Contract)) != 64 {
		t.Fatal("the v1 proposal has no contract digest")
	}
}

// TestV2Observation is SR3.3: a valid v2 observation is accepted, an
// out-of-bounds/enum/format/type-invalid value is an error observation with no
// silent fallback, and the unit is a contract rule (validated at publish), not
// a per-value rule.
func TestV2Observation(t *testing.T) {
	min, max := int64(0), int64(100)
	counter := paramcatalog.Parameter{
		ID: "test.sr3.obs.counter", DisplayName: "SR3 counter", SchemaVersion: 1,
		DigestVersion: paramcatalog.DigestVersionV2, Type: paramcatalog.TypeInteger,
		Scope: paramcatalog.ScopeHost, Cardinality: paramcatalog.CardinalityOne,
		Kind: paramcatalog.KindObserved, Sensitivity: paramcatalog.SensitivityInternal,
		Owner: "seat:catalog-owner", Freshness: "1h", Lifecycle: paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
		Constraints:    &paramcatalog.Constraints{Min: &min, Max: &max}, Unit: "By",
	}
	enum := paramcatalog.Parameter{
		ID: "test.sr3.obs.mode", DisplayName: "SR3 mode", SchemaVersion: 1,
		DigestVersion: paramcatalog.DigestVersionV2, Type: paramcatalog.TypeEnum,
		Scope: paramcatalog.ScopeHost, Cardinality: paramcatalog.CardinalityOne,
		Kind: paramcatalog.KindObserved, Sensitivity: paramcatalog.SensitivityInternal,
		Owner: "seat:catalog-owner", Freshness: "1h", Lifecycle: paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
		Constraints:    &paramcatalog.Constraints{Values: []string{"a", "b"}},
	}
	hostname := paramcatalog.Parameter{
		ID: "test.sr3.obs.hostname", DisplayName: "SR3 hostname", SchemaVersion: 1,
		DigestVersion: paramcatalog.DigestVersionV2, Type: paramcatalog.TypeString,
		Scope: paramcatalog.ScopeHost, Cardinality: paramcatalog.CardinalityOne,
		Kind: paramcatalog.KindObserved, Sensitivity: paramcatalog.SensitivityInternal,
		Owner: "seat:catalog-owner", Freshness: "1h", Lifecycle: paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
		Constraints:    &paramcatalog.Constraints{Format: paramcatalog.FormatHostname},
	}
	for _, p := range []paramcatalog.Parameter{counter, enum, hostname} {
		if err := paramcatalog.ValidateParameter(p); err != nil {
			t.Fatalf("test contract %s is invalid: %v", p.ID, err)
		}
	}
	doc := `{"schemaVersion":2,"parameters":[` +
		mustJSON(t, counter) + `,` + mustJSON(t, enum) + `,` + mustJSON(t, hostname) +
		`],"legacyDims":[],"aliases":[]}`
	catalog, err := paramcatalog.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse the v2 test catalog: %v", err)
	}
	gate := probeProviderGate{allowed: map[string]map[string]struct{}{
		"ext.sr3@1": {
			counter.ID:  {},
			enum.ID:     {},
			hostname.ID: {},
		},
	}}
	now := time.Now().UTC()
	observe := func(id string, value any) (string, string) {
		t.Helper()
		return validateObservation(catalog, nil, gate, supply.Observation{
			ParameterID: id, SchemaVersion: 1, Value: value,
			ObservedAt: now.Add(-time.Minute), Status: supply.StatusOK,
			ProviderRef: "ext.sr3@1",
		}, now)
	}

	if code, detail := observe(counter.ID, float64(42)); code != "" {
		t.Fatalf("valid v2 integer rejected: %s %s", code, detail)
	}
	if code, detail := observe(counter.ID, float64(101)); code != "value-invalid" || !strings.Contains(detail, "above maximum") {
		t.Fatalf("out-of-bounds integer = %s %q, want value-invalid/above maximum", code, detail)
	}
	if code, detail := observe(counter.ID, 42.5); code != "value-invalid" || !strings.Contains(detail, "not an integer") {
		t.Fatalf("fractional integer = %s %q, want value-invalid/not an integer", code, detail)
	}
	if code, detail := observe(enum.ID, "c"); code != "value-invalid" || !strings.Contains(detail, "not one of") {
		t.Fatalf("enum outside values = %s %q, want value-invalid/not one of", code, detail)
	}
	if code, detail := observe(hostname.ID, "not a host name"); code != "value-invalid" || !strings.Contains(detail, "not a valid hostname") {
		t.Fatalf("format-invalid string = %s %q, want value-invalid/hostname", code, detail)
	}

	// The unit is a contract rule, validated at publish, not a per-value rule:
	// an unknown unit fails the contract but a value on it is still a number.
	badUnit := counter
	badUnit.Unit = "sec"
	if err := paramcatalog.ValidateParameter(badUnit); err == nil || !strings.Contains(err.Error(), "not a known UCUM code") {
		t.Fatalf("publish-time unit validation = %v, want unit-unknown", err)
	}
	if err := paramcatalog.ValidateValue(badUnit, float64(5)); err != nil {
		t.Fatalf("the value path must not validate the unit: %v", err)
	}
}

// mustJSON renders one value as JSON for the v2 test document.
func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %T: %v", value, err)
	}
	return string(raw)
}

// TestOpenAPISync is SR3.7: the OpenAPI Parameter schema and the generated
// Portal types both carry the optional v2 fields. The generator is pinned in
// server/portal/package.json (npm run gen:api); this check fails if a field is
// added to one surface and not the other.
func TestOpenAPISync(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	yamlRaw, err := os.ReadFile(filepath.Join(root, "contracts", "openapi-v0.yaml"))
	if err != nil {
		t.Fatalf("read the OpenAPI contract: %v", err)
	}
	tsRaw, err := os.ReadFile(filepath.Join(root, "server", "portal", "src", "lib", "api.gen.ts"))
	if err != nil {
		t.Fatalf("read the generated Portal types: %v", err)
	}
	yaml := string(yamlRaw)
	ts := string(tsRaw)
	for _, want := range []string{
		"digestVersion:",
		"$ref: '#/components/schemas/ParameterConstraints'",
		"$ref: '#/components/schemas/ConceptRef'",
		"ParameterConstraints:",
		"ConceptRef:",
		"description: Contract key of a contract-invalid refusal.",
		"Best-effort contract field named by the shared validator",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("contracts/openapi-v0.yaml is missing %q", want)
		}
	}
	for _, want := range []string{
		"digestVersion?: 1 | 2;",
		`constraints?: components["schemas"]["ParameterConstraints"];`,
		`conceptRefs?: components["schemas"]["ConceptRef"][];`,
		"examples?: unknown[];",
		"ParameterConstraints: {",
		"ConceptRef: {",
		"Contract key of a contract-invalid refusal.",
		"Best-effort contract field named by the shared validator",
		"Full shared-validator detail for a contract-invalid refusal.",
	} {
		if !strings.Contains(ts, want) {
			t.Errorf("server/portal/src/lib/api.gen.ts is missing %q (run npm run gen:api)", want)
		}
	}
}

// TestContractInvalidHTTPDetail proves an owner amendment that fails the shared
// validator is a 422 contract-invalid with the additive typed body (SR5.3):
// parameterId, schemaVersion, field and detail.
func TestContractInvalidHTTPDetail(t *testing.T) {
	srv := &Server{}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/catalog/admissions/test.sr3.http/1/transition", nil)
	err := store.ContractInvalidError{
		ParameterID: "test.sr3.http", SchemaVersion: 1, Field: "unit",
		Detail: `parameter "test.sr3.http": unit "sec" is not a known UCUM code`,
	}
	srv.writeTransitionError(rr, req, "admit",
		store.ParameterAdmission{ParameterID: "test.sr3.http", SchemaVersion: 1}, "user:test", err)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("code = %d, want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	var body struct {
		Code          string `json:"code"`
		ParameterID   string `json:"parameterId"`
		SchemaVersion int    `json:"schemaVersion"`
		Field         string `json:"field"`
		Detail        string `json:"detail"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode the 422 body: %v", err)
	}
	if body.Code != "contract-invalid" || body.ParameterID != "test.sr3.http" ||
		body.SchemaVersion != 1 || body.Field != "unit" ||
		!strings.Contains(body.Detail, "not a known UCUM code") {
		t.Fatalf("422 body = %+v, want contract-invalid/test.sr3.http@1/unit", body)
	}
}
