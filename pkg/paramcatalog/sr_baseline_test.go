package paramcatalog

// SR0 baseline (2026-12-16, pre-SR1). These tests pin the v1 catalog bytes,
// every v1 contract digest, and the exact v1 validation outcomes before SR1
// adds any v2 field. The golden files are generated once with
// SR_BASELINE_UPDATE=1 and then frozen; a change to any of them is a deliberate
// SR1/SR2 decision, not an accident.
//
// The plan is docs/superpowers/plans/2026-12-16-parameter-catalog-semantic-contract-v2.md
// (SR0). The R=1 integration anchor remains TestC5BaselineFleetGoldens and
// TestGoldenR1Parity in server/engine/internal/httpserver.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	// srBaselineCapturedFrom is frozen: the validation golden must stay
	// byte-identical across SR4 (the v1 validation table did not change).
	srBaselineCapturedFrom = "main@337f283 (2026-12-16, pre-SR1)"
	// srBaselineFloorCapturedFrom labels the SR4 v2 floor catalog/contracts
	// goldens. The v1 twin contract digests inside them are the frozen SR0
	// values.
	srBaselineFloorCapturedFrom = "SR4 v2 floor (2026-12-16); v1 twins frozen from main@337f283"
	srBaselineUpdateEnv         = "SR_BASELINE_UPDATE"
	srBaselineCatalogFile       = "sr_baseline_catalog.json"
	srBaselineContractsFile     = "sr_baseline_contracts.json"
	srBaselineValidationFile    = "sr_baseline_validation.json"
)

type srBaselineCatalog struct {
	CapturedFrom    string `json:"capturedFrom"`
	EmbeddedVersion string `json:"embeddedVersion"`
	Canonical       string `json:"canonical"`
}

type srBaselineContract struct {
	ID            string `json:"id"`
	SchemaVersion int    `json:"schemaVersion"`
	Digest        string `json:"digest"`
}

type srBaselineContracts struct {
	CapturedFrom string               `json:"capturedFrom"`
	Contracts    []srBaselineContract `json:"contracts"`
}

type srBaselineValidationCase struct {
	Name      string `json:"name"`
	Document  string `json:"document"`
	WantError string `json:"wantError,omitempty"`
}

type srBaselineValidation struct {
	CapturedFrom string                     `json:"capturedFrom"`
	Cases        []srBaselineValidationCase `json:"cases"`
}

func srBaselineUpdating() bool { return os.Getenv(srBaselineUpdateEnv) != "" }

func srBaselinePath(name string) string { return filepath.Join("testdata", name) }

func srBaselineWrite(t *testing.T, name string, value any) {
	t.Helper()
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatalf("create testdata: %v", err)
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(srBaselinePath(name), raw, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func srBaselineRead(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := os.ReadFile(srBaselinePath(name))
	if err != nil {
		t.Fatalf("read %s (run with %s=1 once): %v", name, srBaselineUpdateEnv, err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("%s has trailing content: %v", name, err)
	}
}

func TestSRBaselineDocument(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	canonical, err := Canonical(c)
	if err != nil {
		t.Fatalf("canonical embedded catalog: %v", err)
	}
	if len(c.Parameters) != 14 {
		t.Fatalf("embedded catalog has %d parameters, want 14 (7 deprecated v1 twins + 7 active v2)", len(c.Parameters))
	}
	want := srBaselineCatalog{
		CapturedFrom:    srBaselineFloorCapturedFrom,
		EmbeddedVersion: EmbeddedVersion(),
		Canonical:       string(canonical),
	}
	if srBaselineUpdating() {
		srBaselineWrite(t, srBaselineCatalogFile, want)
	}
	var got srBaselineCatalog
	srBaselineRead(t, srBaselineCatalogFile, &got)
	if got.CapturedFrom == "" {
		t.Fatal("golden capturedFrom is empty")
	}
	if got.EmbeddedVersion != want.EmbeddedVersion {
		t.Fatalf("EmbeddedVersion = %q, want golden %q", want.EmbeddedVersion, got.EmbeddedVersion)
	}
	if got.Canonical != want.Canonical {
		t.Fatalf("canonical document moved:\n got %s\nwant %s", want.Canonical, got.Canonical)
	}
	sum := sha256.Sum256(append([]byte(VocabularyDigestDomain(c.SchemaVersion)), canonical...))
	if hex.EncodeToString(sum[:]) != got.EmbeddedVersion {
		t.Fatalf("golden embeddedVersion does not hash the golden canonical document")
	}
}

func TestSRBaselineContractDigests(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	contracts := make([]srBaselineContract, 0, len(c.Parameters))
	for _, p := range c.Parameters {
		contracts = append(contracts, srBaselineContract{
			ID:            p.ID,
			SchemaVersion: p.SchemaVersion,
			Digest:        ContractDigest(p),
		})
	}
	sort.Slice(contracts, func(i, j int) bool {
		if contracts[i].ID != contracts[j].ID {
			return contracts[i].ID < contracts[j].ID
		}
		return contracts[i].SchemaVersion < contracts[j].SchemaVersion
	})
	for _, contract := range contracts {
		if len(contract.Digest) != 64 {
			t.Fatalf("%s@%d digest = %q, want 64 hex chars", contract.ID, contract.SchemaVersion, contract.Digest)
		}
	}
	want := srBaselineContracts{CapturedFrom: srBaselineFloorCapturedFrom, Contracts: contracts}
	if srBaselineUpdating() {
		srBaselineWrite(t, srBaselineContractsFile, want)
	}
	var got srBaselineContracts
	srBaselineRead(t, srBaselineContractsFile, &got)
	if got.CapturedFrom == "" {
		t.Fatal("golden capturedFrom is empty")
	}
	if len(got.Contracts) != len(want.Contracts) {
		t.Fatalf("golden has %d contracts, floor has %d", len(got.Contracts), len(want.Contracts))
	}
	for i, contract := range got.Contracts {
		if contract != want.Contracts[i] {
			t.Fatalf("contract golden[%d] = %+v, want %+v", i, contract, want.Contracts[i])
		}
		p, ok := c.LookupVersion(contract.ID, contract.SchemaVersion)
		if !ok {
			t.Fatalf("golden contract %s@%d is absent from the floor", contract.ID, contract.SchemaVersion)
		}
		if got := ContractDigest(p); got != contract.Digest {
			t.Fatalf("%s@%d digest = %q, want golden %q", contract.ID, contract.SchemaVersion, got, contract.Digest)
		}
	}
}

func TestSRBaselineValidationOutcomes(t *testing.T) {
	cases := srBaselineValidationCases()
	if srBaselineUpdating() {
		for i := range cases {
			_, err := Parse([]byte(cases[i].Document))
			if err != nil {
				cases[i].WantError = err.Error()
			} else {
				cases[i].WantError = ""
			}
		}
		srBaselineWrite(t, srBaselineValidationFile, srBaselineValidation{
			CapturedFrom: srBaselineCapturedFrom,
			Cases:        cases,
		})
	}
	var got srBaselineValidation
	srBaselineRead(t, srBaselineValidationFile, &got)
	if got.CapturedFrom == "" {
		t.Fatal("golden capturedFrom is empty")
	}
	if len(got.Cases) != len(cases) {
		t.Fatalf("golden has %d cases, source has %d (run with %s=1 to update)",
			len(got.Cases), len(cases), srBaselineUpdateEnv)
	}
	for i, tc := range got.Cases {
		if tc.Name != cases[i].Name || tc.Document != cases[i].Document {
			t.Fatalf("golden case[%d] drifted from the source table", i)
		}
		_, err := Parse([]byte(tc.Document))
		if tc.WantError == "" {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.Name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: expected error %q, got nil", tc.Name, tc.WantError)
			continue
		}
		if err.Error() != tc.WantError {
			t.Errorf("%s: error = %q, want %q", tc.Name, err.Error(), tc.WantError)
		}
	}
}

// srBaselineValidationCases is the fixed v1 validation table. It is deliberately
// close to the current parser: it pins the regex-only domain, the enum without
// values, the json-any behavior, and the exact fail-closed error strings.
func srBaselineValidationCases() []srBaselineValidationCase {
	valid := func(name string, doc map[string]any) srBaselineValidationCase {
		return srBaselineValidationCase{Name: name, Document: srMustJSON(doc)}
	}
	invalid := func(name string, doc map[string]any) srBaselineValidationCase {
		return srBaselineValidationCase{Name: name, Document: srMustJSON(doc)}
	}
	param := func(id string) map[string]any { return srParamMap(id) }
	catalog := func(params ...map[string]any) map[string]any {
		return srCatalogMap(params, nil, nil)
	}

	cases := []srBaselineValidationCase{
		valid("valid_minimal", catalog(param("sr.valid"))),
		valid("valid_version_domain", catalog(srVersionParam("db.engine.version", `^\d+(\.\d+){1,3}$`))),
		valid("valid_integer_domain_ignored", catalog(srIntegerParam("sr.integer", `^[0-9]+$`))),
		valid("valid_enum_without_values", catalog(srTypedParam("sr.enum", TypeEnum))),
		valid("valid_json_any", catalog(srTypedParam("sr.json", TypeJSON))),
		valid("valid_multi_version", catalog(
			srParamWith("sr.multi", func(p map[string]any) {
				p["lifecycle"] = LifecycleDeprecated
				p["replacedBy"] = 2
			}),
			srParamWith("sr.multi", func(p map[string]any) {
				p["schemaVersion"] = 2
			}),
		)),
		invalid("invalid_domain_regex", catalog(srVersionParam("sr.badregex", `[`))),
		invalid("invalid_missing_freshness", catalog(srParamWith("sr.nofresh", func(p map[string]any) {
			delete(p, "freshness")
		}))),
		invalid("invalid_endpoint_without_kinds", catalog(srParamWith("sr.endpoint", func(p map[string]any) {
			p["scope"] = ScopeEndpoint
			p["cardinality"] = CardinalityPerEndpoint
		}))),
		invalid("invalid_duplicate_parameter", catalog(param("sr.dup"), param("sr.dup"))),
		invalid("invalid_two_active_versions", catalog(
			srParamWith("sr.two", func(p map[string]any) { p["schemaVersion"] = 1 }),
			srParamWith("sr.two", func(p map[string]any) { p["schemaVersion"] = 2 }),
		)),
		invalid("invalid_unknown_type", catalog(srTypedParam("sr.type", "bogus"))),
		invalid("invalid_duplicate_alias", srCatalogMap(
			[]map[string]any{param("x.param")},
			[]string{"aliasA"},
			[]map[string]any{
				{"from": "aliasA", "to": "x.param", "lifecycle": AliasLifecycleActive},
				{"from": "aliasA", "to": "x.param", "lifecycle": AliasLifecycleDeprecated},
			},
		)),
		invalid("invalid_alias_multiple_targets", srCatalogMap(
			[]map[string]any{param("x.param"), param("y.param")},
			[]string{"aliasA"},
			[]map[string]any{
				{"from": "aliasA", "to": "x.param", "lifecycle": AliasLifecycleActive},
				{"from": "aliasA", "to": "y.param", "lifecycle": AliasLifecycleActive},
			},
		)),
		invalid("invalid_alias_chain", srCatalogMap(
			[]map[string]any{param("x.param")},
			[]string{"a", "b"},
			[]map[string]any{
				{"from": "a", "to": "b", "lifecycle": AliasLifecycleActive},
				{"from": "b", "to": "x.param", "lifecycle": AliasLifecycleActive},
			},
		)),
		invalid("invalid_alias_unknown_source", srCatalogMap(
			[]map[string]any{param("x.param")},
			nil,
			[]map[string]any{{"from": "nope", "to": "x.param", "lifecycle": AliasLifecycleActive}},
		)),
		invalid("invalid_alias_self", srCatalogMap(
			[]map[string]any{param("x.param")},
			[]string{"a"},
			[]map[string]any{{"from": "a", "to": "a", "lifecycle": AliasLifecycleActive}},
		)),
		invalid("invalid_missing_display_name", catalog(srParamWith("sr.noname", func(p map[string]any) {
			delete(p, "displayName")
		}))),
		invalid("invalid_missing_owner", catalog(srParamWith("sr.noowner", func(p map[string]any) {
			delete(p, "owner")
		}))),
		invalid("invalid_replaced_by_same", catalog(srParamWith("sr.same", func(p map[string]any) {
			p["lifecycle"] = LifecycleDeprecated
			p["replacedBy"] = 1
		}))),
		invalid("invalid_legacy_dim_collides", srCatalogMap(
			[]map[string]any{param("x.param")},
			[]string{"x.param"},
			nil,
		)),
		invalid("invalid_unknown_lifecycle", catalog(srParamWith("sr.lifecycle", func(p map[string]any) {
			p["lifecycle"] = "bogus"
		}))),
		invalid("invalid_unknown_scope", catalog(srParamWith("sr.scope", func(p map[string]any) {
			p["scope"] = "bogus"
		}))),
		invalid("invalid_unknown_cardinality", catalog(srParamWith("sr.cardinality", func(p map[string]any) {
			p["cardinality"] = "bogus"
		}))),
		invalid("invalid_unknown_kind", catalog(srParamWith("sr.kind", func(p map[string]any) {
			p["kind"] = "bogus"
		}))),
		invalid("invalid_unknown_sensitivity", catalog(srParamWith("sr.sensitivity", func(p map[string]any) {
			p["sensitivity"] = "bogus"
		}))),
		invalid("invalid_unknown_write_authority", catalog(srParamWith("sr.authority", func(p map[string]any) {
			p["writeAuthority"] = "bogus"
		}))),
		invalid("invalid_schema_version_zero", catalog(srParamWith("sr.zero", func(p map[string]any) {
			p["schemaVersion"] = 0
		}))),
		{
			Name:     "invalid_empty_document",
			Document: "",
		},
		{
			Name:     "invalid_trailing_json",
			Document: srMustJSON(catalog(param("sr.trailing"))) + "{}",
		},
		{
			Name: "invalid_unknown_field",
			Document: srMustJSON(func() map[string]any {
				doc := catalog(param("sr.unknownfield"))
				doc["bogus"] = true
				return doc
			}()),
		},
	}
	return cases
}

func srParamMap(id string) map[string]any {
	return map[string]any{
		"id":             id,
		"displayName":    "test",
		"description":    "test-parameter",
		"schemaVersion":  1,
		"type":           TypeString,
		"scope":          ScopeHost,
		"cardinality":    CardinalityOne,
		"kind":           KindObserved,
		"sensitivity":    SensitivityInternal,
		"owner":          "seat:catalog-owner",
		"freshness":      "1h",
		"lifecycle":      LifecycleActive,
		"writeAuthority": WriteAuthorityProbeOnly,
	}
}

func srParamWith(id string, mutate func(map[string]any)) map[string]any {
	p := srParamMap(id)
	mutate(p)
	return p
}

func srTypedParam(id, typ string) map[string]any {
	return srParamWith(id, func(p map[string]any) { p["type"] = typ })
}

func srVersionParam(id, domain string) map[string]any {
	return srParamWith(id, func(p map[string]any) {
		p["type"] = TypeVersion
		p["scope"] = ScopeEndpoint
		p["cardinality"] = CardinalityPerEndpoint
		p["endpointKinds"] = []string{"sqlserver"}
		p["domain"] = domain
	})
}

func srIntegerParam(id, domain string) map[string]any {
	return srParamWith(id, func(p map[string]any) {
		p["type"] = TypeInteger
		p["domain"] = domain
	})
}

func srCatalogMap(params []map[string]any, legacyDims []string, aliases []map[string]any) map[string]any {
	if legacyDims == nil {
		legacyDims = []string{}
	}
	doc := map[string]any{
		"schemaVersion": SchemaVersionV1,
		"parameters":    params,
		"legacyDims":    legacyDims,
	}
	if aliases != nil {
		doc["aliases"] = aliases
	}
	return doc
}

func srMustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("sr baseline JSON: %v", err))
	}
	return string(raw)
}
