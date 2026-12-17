package paramcatalog

// SR3 tests for the shared catalog package: the admission contract-identity
// projection closes the v1 kind/unit digest blind spot. The v1 floor goldens
// were retired by SR4 and replaced by TestFloorV2Golden/TestFloorV1DigestsStillAvailable
// in sr4_test.go. The plan is
// docs/superpowers/plans/2026-12-16-parameter-catalog-semantic-contract-v2.md.

import (
	"testing"
)

// TestAdmissionV1ContractIdentity is SR3.6/A5 at the shared-package level: the
// admission identity projection rejects a kind or unit change at the same v1
// (id, schemaVersion) even though the v1 contract digest excludes both, and it
// ignores metadata. A v2 contract uses the v2 digest, which already covers
// kind, unit and constraints.
func TestAdmissionV1ContractIdentity(t *testing.T) {
	v1 := sr1Param("sr3.identity", 0, TypeInteger)
	v1.Unit = "anything" // v1 free text: excluded from the v1 digest
	base := ContractIdentityDigest(v1)
	if base == "" {
		t.Fatal("v1 identity digest is empty")
	}

	semantic := []struct {
		name   string
		mutate func(*Parameter)
	}{
		{"kind", func(p *Parameter) { p.Kind = KindDerived }},
		{"unit", func(p *Parameter) { p.Unit = "s" }},
		{"type", func(p *Parameter) { p.Type = TypeString }},
		{"domain", func(p *Parameter) { p.Domain = `^\d+$` }},
		{"scope", func(p *Parameter) { p.Scope = ScopeEndpoint; p.EndpointKinds = []string{"sqlserver"} }},
		{"writeAuthority", func(p *Parameter) { p.WriteAuthority = WriteAuthorityManual }},
	}
	for _, tc := range semantic {
		changed := v1
		tc.mutate(&changed)
		if got := ContractIdentityDigest(changed); got == base {
			t.Errorf("%s change did not move the v1 identity digest", tc.name)
		}
	}

	metadata := []struct {
		name   string
		mutate func(*Parameter)
	}{
		{"displayName", func(p *Parameter) { p.DisplayName = "renamed" }},
		{"description", func(p *Parameter) { p.Description = "new description" }},
		{"owner", func(p *Parameter) { p.Owner = "user:other" }},
		{"lifecycle", func(p *Parameter) { p.Lifecycle = LifecycleDeprecated }},
		{"replacedBy", func(p *Parameter) { p.ReplacedBy = 2 }},
		{"conceptRefs", func(p *Parameter) { p.ConceptRefs = []ConceptRef{{System: "docs", ID: "v1"}} }},
		{"examples", func(p *Parameter) { p.Examples = []any{7} }},
	}
	for _, tc := range metadata {
		changed := v1
		tc.mutate(&changed)
		if got := ContractIdentityDigest(changed); got != base {
			t.Errorf("%s metadata change moved the v1 identity digest", tc.name)
		}
	}

	// The v1 contract digest keeps its blind spot: the projection is what closes
	// it, not a digest change.
	kindChanged := v1
	kindChanged.Kind = KindDerived
	unitChanged := v1
	unitChanged.Unit = "s"
	if ContractDigest(kindChanged) != ContractDigest(v1) || ContractDigest(unitChanged) != ContractDigest(v1) {
		t.Fatal("the v1 contract digest moved on kind/unit; existing locks would break")
	}

	// A v2 contract's identity is its v2 contract digest: kind, unit and
	// constraints are semantic, metadata is not.
	v2 := sr1V2("sr3.identity.v2", TypeInteger)
	v2.Unit = "By"
	v2.Constraints = &Constraints{Min: sr1Int64(0)}
	v2Base := ContractIdentityDigest(v2)
	if v2Base != ContractDigest(v2) {
		t.Fatal("a v2 contract identity must be its v2 contract digest")
	}
	for name, changed := range map[string]Parameter{
		"kind":        func() Parameter { p := v2; p.Kind = KindDerived; return p }(),
		"unit":        func() Parameter { p := v2; p.Unit = "KiBy"; return p }(),
		"constraints": func() Parameter { p := v2; p.Constraints = &Constraints{Min: sr1Int64(1)}; return p }(),
	} {
		if got := ContractIdentityDigest(changed); got == v2Base {
			t.Errorf("%s change did not move the v2 identity digest", name)
		}
	}
	metadataV2 := v2
	metadataV2.DisplayName = "renamed"
	metadataV2.Description = "new description"
	metadataV2.Owner = "user:other"
	metadataV2.Lifecycle = LifecycleDeprecated
	metadataV2.ConceptRefs = []ConceptRef{{System: "docs", ID: "v2"}}
	metadataV2.Examples = []any{0}
	if got := ContractIdentityDigest(metadataV2); got != v2Base {
		t.Fatal("v2 metadata moved the identity digest")
	}
}
