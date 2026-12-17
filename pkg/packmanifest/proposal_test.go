package packmanifest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// TestValidateV2ProposalFields proves the optional semantic proposal fields are
// accepted when they carry catalog enum values, a positive duration and a
// compilable domain regexp.
func TestValidateV2ProposalFields(t *testing.T) {
	m := probeManifest()
	provides := &m.Parameters.Provides[0]
	provides.Scope = "endpoint"
	provides.Cardinality = "per-endpoint"
	provides.Sensitivity = "internal"
	provides.Freshness = "1h"
	provides.Domain = `^\d+\.\d+(\.\d+)?$`
	provides.WriteAuthority = "probe-only"
	if err := Validate(m); err != nil {
		t.Fatalf("valid proposal fields rejected: %v", err)
	}
}

// TestValidateV2ProposalFieldsAreOptional proves an edge to an existing
// admitted contract may omit every semantic field: the catalog wins.
func TestValidateV2ProposalFieldsAreOptional(t *testing.T) {
	m := probeManifest()
	if err := Validate(m); err != nil {
		t.Fatalf("manifest without proposal fields rejected: %v", err)
	}
}

func TestValidateV2ProposalFieldsRejectInvalidShape(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ParameterContract)
		want   string
	}{
		{"scope", func(ct *ParameterContract) { ct.Scope = "zone" }, "scope"},
		{"cardinality", func(ct *ParameterContract) { ct.Cardinality = "two" }, "cardinality"},
		{"sensitivity", func(ct *ParameterContract) { ct.Sensitivity = "top-secret" }, "sensitivity"},
		{"writeAuthority", func(ct *ParameterContract) { ct.WriteAuthority = "root" }, "writeAuthority"},
		{"freshness zero", func(ct *ParameterContract) { ct.Freshness = "0s" }, "freshness"},
		{"freshness negative", func(ct *ParameterContract) { ct.Freshness = "-1h" }, "freshness"},
		{"freshness malformed", func(ct *ParameterContract) { ct.Freshness = "soon" }, "freshness"},
		{"domain regexp", func(ct *ParameterContract) { ct.Domain = "[" }, "domain regex"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := probeManifest()
			tc.mutate(&m.Parameters.Provides[0])
			err := Validate(m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

// TestDecodeManifestOldProposalCompatibility proves a pre-M4 manifest without
// the semantic fields still parses and validates, and that an unknown field
// still fails closed.
func TestDecodeManifestOldProposalCompatibility(t *testing.T) {
	raw, err := json.Marshal(probeManifest())
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"scope", "cardinality", "sensitivity", "freshness", "domain", "writeAuthority"} {
		if bytes.Contains(raw, []byte(`"`+field+`"`)) {
			t.Fatalf("old manifest fixture carries the new field %q: %s", field, raw)
		}
	}
	m, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("old manifest rejected: %v", err)
	}
	if err := Validate(m); err != nil {
		t.Fatalf("old manifest failed validation: %v", err)
	}

	unknown := []byte(`{"apiVersion":"relando.ext/v2","id":"ext.a.b","rev":1,"parameters":{"provides":[{"id":"x.param","schemaVersion":1,"writeAuthorityy":"executor"}]}}`)
	if _, err := DecodeManifest(unknown); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("DecodeManifest(unknown proposal field) = %v, want unknown field error", err)
	}
}

// TestDecodeManifestProposalFieldsRoundTrip proves the new fields are part of
// the wire shape.
func TestDecodeManifestProposalFieldsRoundTrip(t *testing.T) {
	m := probeManifest()
	provides := &m.Parameters.Provides[0]
	provides.Scope = "endpoint"
	provides.Cardinality = "per-endpoint"
	provides.Sensitivity = "internal"
	provides.Freshness = "1h"
	provides.Domain = `^\d+$`
	provides.WriteAuthority = "probe-only"
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("manifest with proposal fields rejected: %v", err)
	}
	got := decoded.Parameters.Provides[0]
	if got.Scope != "endpoint" || got.Cardinality != "per-endpoint" || got.Sensitivity != "internal" ||
		got.Freshness != "1h" || got.Domain != `^\d+$` || got.WriteAuthority != "probe-only" {
		t.Fatalf("decoded proposal fields = %+v", got)
	}
	if err := Validate(decoded); err != nil {
		t.Fatalf("decoded manifest failed validation: %v", err)
	}
}

// TestSR1ProposalUsesCatalogValidator proves the pack proposal shape is checked
// by the shared catalog validator, not a second enum/regex rule set.
func TestSR1ProposalUsesCatalogValidator(t *testing.T) {
	cases := []struct {
		name string
		ct   ParameterContract
		want string
	}{
		{"scope", ParameterContract{ID: "sr.param", SchemaVersion: 1, Scope: "bogus"}, `scope "bogus" is not one of`},
		{"type", ParameterContract{ID: "sr.param", SchemaVersion: 1, Type: "bogus"}, `type "bogus" is not one of`},
		{"domain", ParameterContract{ID: "sr.param", SchemaVersion: 1, Domain: "["}, "domain regex"},
	}
	for _, tc := range cases {
		err := validateContract("provides", 0, tc.ct)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// v2ProposalContract is one valid v2 proposal contract for the packmanifest
// tests. The manifest fixture uses type version, so the v2 pattern constraint
// keeps the probe output type consistent.
func v2ProposalContract() ParameterContract {
	return ParameterContract{
		ID: "test.sr3.v2.proposal", SchemaVersion: 1, Type: "version",
		Scope: "host", Cardinality: "one", Sensitivity: "internal",
		Freshness: "1h", WriteAuthority: "probe-only",
		DigestVersion: 2,
		Constraints:   &paramcatalog.Constraints{Pattern: `^\d+\.\d+$`},
		ConceptRefs:   []paramcatalog.ConceptRef{{System: "sr3", ID: "proposal"}},
		Examples:      []any{"1.2"},
	}
}

// TestValidateV2ProposalFieldsV2 proves the optional v2 fields are accepted and
// validated by the shared catalog validator (SR3).
func TestValidateV2ProposalFieldsV2(t *testing.T) {
	if err := validateContract("provides", 0, v2ProposalContract()); err != nil {
		t.Fatalf("valid v2 proposal rejected: %v", err)
	}
	// A v2 integer contract with a UCUM unit is valid too.
	ct := v2ProposalContract()
	ct.Type = "integer"
	ct.Constraints = &paramcatalog.Constraints{Min: srProposalInt64(0), Max: srProposalInt64(10)}
	ct.Unit = "By"
	ct.Examples = []any{0, 10}
	if err := validateContract("provides", 0, ct); err != nil {
		t.Fatalf("valid v2 integer proposal rejected: %v", err)
	}
}

// TestValidateV2ProposalFieldsRejectsV2Violations proves the v2 semantic rules
// are the shared catalog rules: no duplicate regex/unit/constraint validation.
func TestValidateV2ProposalFieldsRejectsV2Violations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ParameterContract)
		want   string
	}{
		{"constraints without digestVersion", func(ct *ParameterContract) { ct.DigestVersion = 0 }, "digestVersion 2 required for constraints"},
		{"unknown unit", func(ct *ParameterContract) {
			ct.Type = "integer"
			ct.Constraints = nil
			ct.Unit = "sec"
		}, "not a known UCUM code"},
		{"domain in v2", func(ct *ParameterContract) { ct.Domain = `^\d+$` }, "domain is deprecated"},
		{"bad pattern", func(ct *ParameterContract) { ct.Constraints.Pattern = "[" }, "constraints.pattern"},
		{"unit on a version", func(ct *ParameterContract) { ct.Unit = "By" }, "unit is only allowed for type"},
		{"unsupported digestVersion", func(ct *ParameterContract) { ct.DigestVersion = 3 }, "digestVersion 3 is not supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct := v2ProposalContract()
			tc.mutate(&ct)
			err := validateContract("provides", 0, ct)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
	// enum without values is a v2 rule too.
	ct := v2ProposalContract()
	ct.Type = "enum"
	ct.Constraints = nil
	ct.Examples = nil
	if err := validateContract("provides", 0, ct); err == nil || !strings.Contains(err.Error(), "constraints.values required") {
		t.Fatalf("enum without values = %v, want constraints.values required", err)
	}
}

// TestDecodeManifestV2ProposalFieldsRoundTrip proves the v2 fields are part of
// the pack wire shape and survive DecodeManifest.
func TestDecodeManifestV2ProposalFieldsRoundTrip(t *testing.T) {
	m := probeManifest()
	v2 := v2ProposalContract()
	v2.ID = m.Parameters.Provides[0].ID
	m.Parameters.Provides[0] = v2
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("manifest with v2 proposal fields rejected: %v", err)
	}
	got := decoded.Parameters.Provides[0]
	if got.DigestVersion != 2 || got.Constraints == nil || got.Constraints.Pattern != `^\d+\.\d+$` ||
		len(got.ConceptRefs) != 1 || len(got.Examples) != 1 {
		t.Fatalf("decoded v2 proposal fields = %+v", got)
	}
	if err := Validate(decoded); err != nil {
		t.Fatalf("decoded v2 manifest failed validation: %v", err)
	}
}

func srProposalInt64(v int64) *int64 { return &v }
