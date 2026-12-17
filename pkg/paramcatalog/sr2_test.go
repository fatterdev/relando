package paramcatalog

import "testing"

// TestSR2ContractIdentityDigestV1 proves the v1 admission identity projection
// closes the v1 digest blind spots: kind and unit move it, metadata does not,
// while the v1 contract digest still ignores kind and unit.
func TestSR2ContractIdentityDigestV1(t *testing.T) {
	base := sr1Param("sr2.identity", 0, TypeString)
	base.Unit = "anything"
	base.Kind = KindManual
	want := ContractIdentityDigest(base)
	if len(want) != 64 {
		t.Fatalf("identity digest = %q, want 64 hex chars", want)
	}

	kindChanged := base
	kindChanged.Kind = KindDerived
	unitChanged := base
	unitChanged.Unit = "s"
	if ContractDigest(base) != ContractDigest(kindChanged) {
		t.Fatal("the v1 contract digest unexpectedly covers kind")
	}
	if ContractDigest(base) != ContractDigest(unitChanged) {
		t.Fatal("the v1 contract digest unexpectedly covers unit")
	}
	if ContractIdentityDigest(kindChanged) == want {
		t.Fatal("a kind change did not move the v1 identity digest")
	}
	if ContractIdentityDigest(unitChanged) == want {
		t.Fatal("a unit change did not move the v1 identity digest")
	}

	same := base
	same.DisplayName = "renamed"
	same.Description = "other"
	same.Owner = "user:someone"
	same.Lifecycle = LifecycleDeprecated
	same.ReplacedBy = 3
	same.ConceptRefs = []ConceptRef{{System: "docs", ID: "x"}}
	same.Examples = []any{"x"}
	if got := ContractIdentityDigest(same); got != want {
		t.Fatalf("metadata changed the v1 identity digest: %s != %s", got, want)
	}

	for name, mutate := range map[string]func(*Parameter){
		"id":             func(p *Parameter) { p.ID = "sr2.identity.other" },
		"schemaVersion":  func(p *Parameter) { p.SchemaVersion = 2 },
		"type":           func(p *Parameter) { p.Type = TypeInteger },
		"scope":          func(p *Parameter) { p.Scope = ScopeEndpoint },
		"cardinality":    func(p *Parameter) { p.Cardinality = CardinalityMany },
		"endpointKinds":  func(p *Parameter) { p.EndpointKinds = []string{"sqlserver"} },
		"sensitivity":    func(p *Parameter) { p.Sensitivity = SensitivityPublic },
		"freshness":      func(p *Parameter) { p.Freshness = "24h" },
		"domain":         func(p *Parameter) { p.Domain = "^x$" },
		"writeAuthority": func(p *Parameter) { p.WriteAuthority = WriteAuthorityExecutor },
	} {
		changed := base
		mutate(&changed)
		if got := ContractIdentityDigest(changed); got == want {
			t.Errorf("%s change did not move the v1 identity digest", name)
		}
	}
}

// TestSR2ContractIdentityDigestV2 proves a v2 contract's identity is exactly
// its contract digest: kind, unit and constraints are covered, metadata is not.
func TestSR2ContractIdentityDigestV2(t *testing.T) {
	base := sr1V2("sr2.identity.v2", TypeInteger)
	base.Constraints = &Constraints{Min: sr1Int64(0)}
	base.Unit = "By"
	want := ContractIdentityDigest(base)
	if len(want) != 64 {
		t.Fatalf("identity digest = %q, want 64 hex chars", want)
	}
	if want != ContractDigest(base) {
		t.Fatal("v2 identity digest must equal the v2 contract digest")
	}

	same := base
	same.DisplayName = "renamed"
	same.Description = "other"
	same.Owner = "user:someone"
	same.Lifecycle = LifecycleDeprecated
	same.ReplacedBy = 3
	same.ConceptRefs = []ConceptRef{{System: "docs", ID: "x"}}
	same.Examples = []any{1}
	if got := ContractIdentityDigest(same); got != want {
		t.Fatalf("metadata changed the v2 identity digest: %s != %s", got, want)
	}
	for name, mutate := range map[string]func(*Parameter){
		"kind":        func(p *Parameter) { p.Kind = KindDerived },
		"unit":        func(p *Parameter) { p.Unit = "KiBy" },
		"constraints": func(p *Parameter) { p.Constraints.Max = sr1Int64(10) },
	} {
		changed := base
		mutate(&changed)
		if got := ContractIdentityDigest(changed); got == want {
			t.Errorf("%s change did not move the v2 identity digest", name)
		}
	}
}

// TestSR2DocumentDigestDomains proves the v1 and v2 document domains are
// distinct even when the parameter set is identical.
func TestSR2DocumentDigestDomains(t *testing.T) {
	p := sr1Param("sr2.domain", 0, TypeString)
	v1 := &Catalog{SchemaVersion: SchemaVersionV1, Parameters: []Parameter{p}, LegacyDims: []string{}, AliasList: []Alias{}}
	v2 := &Catalog{SchemaVersion: SchemaVersionV2, Parameters: []Parameter{p}, LegacyDims: []string{}, AliasList: []Alias{}}
	d1, err := Digest(v1)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Digest(v2)
	if err != nil {
		t.Fatal(err)
	}
	if d1 == d2 {
		t.Fatalf("v1 and v2 document digests are identical: %s", d1)
	}
	if again, _ := Digest(v2); again != d2 {
		t.Fatalf("v2 document digest is not stable: %s != %s", again, d2)
	}
}

// TestSR2V1DigestInV2Document proves a v1 contract keeps its v1 contract digest
// when it travels in a v2 document; only the document digest changes.
func TestSR2V1DigestInV2Document(t *testing.T) {
	floor, err := Load()
	if err != nil {
		t.Fatalf("load floor: %v", err)
	}
	v2 := sr1V2("sr2.document.v2", TypeInteger)
	v2.Constraints = &Constraints{Min: sr1Int64(0)}
	v2.Unit = "By"
	params := append([]Parameter{}, floor.Parameters...)
	params = append(params, v2)
	doc := &Catalog{
		SchemaVersion: SchemaVersionV2,
		Parameters:    params,
		LegacyDims:    append([]string{}, floor.LegacyDims...),
		AliasList:     floor.AliasEntries(),
	}
	canonical, err := Canonical(doc)
	if err != nil {
		t.Fatalf("canonical v2 document: %v", err)
	}
	parsed, err := Parse(canonical)
	if err != nil {
		t.Fatalf("parse v2 document: %v", err)
	}
	for _, p := range floor.Parameters {
		got, ok := parsed.LookupVersion(p.ID, p.SchemaVersion)
		if !ok {
			t.Fatalf("v1 contract %s@%d missing from the v2 document", p.ID, p.SchemaVersion)
		}
		if ContractDigest(got) != ContractDigest(p) {
			t.Fatalf("v1 contract digest moved in a v2 document: %s@%d", p.ID, p.SchemaVersion)
		}
		if ContractIdentityDigest(got) == "" {
			t.Fatalf("v1 identity digest is empty for %s@%d", p.ID, p.SchemaVersion)
		}
	}
	gotV2, ok := parsed.LookupVersion(v2.ID, v2.SchemaVersion)
	if !ok {
		t.Fatal("v2 contract missing from the v2 document")
	}
	if ContractDigest(gotV2) == "" || ContractIdentityDigest(gotV2) != ContractDigest(gotV2) {
		t.Fatalf("v2 contract digest/identity mismatch: %+v", gotV2)
	}
}
