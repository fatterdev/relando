package paramcatalog

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// paramDoc renders one host-scoped observed parameter for a test document.
// extra is appended to the object (for example `,"replacedBy":2`).
func paramDoc(id string, version int, lifecycle, extra string) string {
	return fmt.Sprintf(
		`{"id":%q,"displayName":"test","description":"test-parameter","schemaVersion":%d,"type":"string","scope":"host","cardinality":"one","kind":"observed","sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":%q,"writeAuthority":"probe-only"%s}`,
		id, version, lifecycle, extra,
	)
}

// catalogDoc renders a catalog document. Each slice holds raw JSON elements. A
// nil aliases slice omits the key (legacy derivation); a non-nil empty slice
// emits an authoritative empty array.
func catalogDoc(params, legacyDims, aliases, legacyAliases []string) string {
	doc := `{"schemaVersion":1,"parameters":[` + strings.Join(params, ",") + `],"legacyDims":[` + strings.Join(legacyDims, ",") + `]`
	if aliases != nil {
		doc += `,"aliases":[` + strings.Join(aliases, ",") + `]`
	}
	if legacyAliases != nil {
		doc += `,"legacyAliases":[` + strings.Join(legacyAliases, ",") + `]`
	}
	return doc + "}"
}

func TestLoadCanonicalSlice(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p, ok := c.Lookup("db.engine.version")
	if !ok {
		t.Fatal("db.engine.version missing")
	}
	if p.SchemaVersion != 2 || p.Type != TypeVersion || p.Scope != ScopeEndpoint {
		t.Fatalf("db.engine.version contract = %+v", p)
	}
	if p.DigestVersion != DigestVersionV2 || p.Constraints == nil ||
		p.Constraints.Pattern != `^\d+(\.\d+){1,3}$` {
		t.Fatalf("db.engine.version v2 contract = %+v", p)
	}
	if p.Sensitivity != SensitivityInternal || p.Freshness != "1h" || p.Owner != "seat:catalog-owner" {
		t.Fatalf("db.engine.version metadata = %+v", p)
	}
	if len(p.EndpointKinds) != 1 || p.EndpointKinds[0] != "sqlserver" {
		t.Fatalf("db.engine.version endpointKinds = %v", p.EndpointKinds)
	}
	if p.WriteAuthority != WriteAuthorityProbeOnly {
		t.Fatalf("db.engine.version writeAuthority = %q", p.WriteAuthority)
	}
	shared, ok := c.Lookup("sql.shared")
	if !ok {
		t.Fatal("sql.shared missing")
	}
	if shared.Scope != ScopeHost || shared.WriteAuthority != WriteAuthorityExecutor {
		t.Fatalf("sql.shared contract = %+v", shared)
	}
	if !c.KnownDim("db.engine.version") || !c.KnownDim("dbEngineVersion") || !c.KnownDim("entryApplied") {
		t.Fatal("expected catalogued and legacy dims to be known")
	}
	if c.KnownDim("not.a.parameter") {
		t.Fatal("unknown dim must not be known")
	}
}

func TestParameterForDim(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := c.ParameterForDim("db.engine.version"); !ok || p.ID != "db.engine.version" {
		t.Fatalf("canonical dim = %+v, %v", p, ok)
	}
	if p, ok := c.ParameterForDim("dbEngineVersion"); !ok || p.ID != "db.engine.version" {
		t.Fatalf("legacy alias dim = %+v, %v", p, ok)
	}
	if _, ok := c.ParameterForDim("sql"); ok {
		t.Fatal("matcher alias of a derived parameter must not resolve to a catalogued parameter")
	}
	if _, ok := c.ParameterForDim("windowsVersion"); ok {
		t.Fatal("legacy-only dim must not resolve to a catalogued parameter")
	}
	if _, ok := c.ParameterForDim("not.a.parameter"); ok {
		t.Fatal("unknown dim must not resolve")
	}
}

// TestParameterForDimMultiVersion proves the legacy-alias normalization scans
// active versions only: a deprecated version cannot make the normalized match
// ambiguous.
func TestParameterForDimMultiVersion(t *testing.T) {
	multi := catalogDoc(
		[]string{
			paramDoc("db.engine.version", 1, "deprecated", `,"replacedBy":2`),
			paramDoc("db.engine.version", 2, "active", ""),
		},
		[]string{`"dbEngineVersion"`}, nil, []string{`"dbEngineVersion"`},
	)
	c, err := Parse([]byte(multi))
	if err != nil {
		t.Fatalf("multi-version catalog rejected: %v", err)
	}
	p, ok := c.ParameterForDim("dbEngineVersion")
	if !ok || p.ID != "db.engine.version" || p.SchemaVersion != 2 {
		t.Fatalf("legacy normalization = %+v, %v; want the active v2", p, ok)
	}

	// A deprecated id with the same normalized form as the active one must not
	// contribute to the match count.
	deprecatedTwin := catalogDoc(
		[]string{
			paramDoc("db.engine.version", 2, "active", ""),
			paramDoc("dbengine.version", 1, "deprecated", ""),
		},
		[]string{`"dbEngineVersion"`}, nil, []string{`"dbEngineVersion"`},
	)
	c, err = Parse([]byte(deprecatedTwin))
	if err != nil {
		t.Fatalf("deprecated twin catalog rejected: %v", err)
	}
	p, ok = c.ParameterForDim("dbEngineVersion")
	if !ok || p.ID != "db.engine.version" {
		t.Fatalf("deprecated twin made the match ambiguous: %+v, %v", p, ok)
	}

	// Two active ids with the same normalized form are ambiguous: fail closed.
	ambiguous := catalogDoc(
		[]string{
			paramDoc("db.engine.version", 1, "active", ""),
			paramDoc("dbengine.version", 1, "active", ""),
		},
		[]string{`"dbEngineVersion"`}, nil, []string{`"dbEngineVersion"`},
	)
	c, err = Parse([]byte(ambiguous))
	if err != nil {
		t.Fatalf("ambiguous catalog rejected: %v", err)
	}
	if _, ok := c.ParameterForDim("dbEngineVersion"); ok {
		t.Fatal("two active normalized matches must not resolve")
	}
}

func TestValidateProviderAndExecutorContracts(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateProvides([]Contract{{ID: "db.engine.version", SchemaVersion: 1, Type: TypeVersion, EndpointKinds: []string{"sqlserver"}}}); err != nil {
		t.Fatalf("valid provides rejected: %v", err)
	}
	if err := c.ValidateProvides([]Contract{{ID: "db.engine.version", SchemaVersion: 3, Type: TypeVersion}}); err == nil {
		t.Fatal("schema mismatch must fail")
	}
	if err := c.ValidateProvides([]Contract{{ID: "db.engine.version", SchemaVersion: 1, Type: TypeVersion, EndpointKinds: []string{"postgres"}}}); err == nil {
		t.Fatal("endpoint kind mismatch must fail")
	}
	if err := c.ValidateProvides([]Contract{{ID: "missing.parameter", SchemaVersion: 1}}); err == nil {
		t.Fatal("unknown parameter must fail")
	}
	if err := c.ValidateRequires([]Contract{{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}}, {ID: "sql.shared", SchemaVersion: 1}}); err != nil {
		t.Fatalf("valid requires rejected: %v", err)
	}
	if err := c.ValidateProduces([]Contract{{ID: "sql.shared", SchemaVersion: 1}}); err != nil {
		t.Fatalf("valid produces rejected: %v", err)
	}
	if err := c.ValidateProduces([]Contract{{ID: "db.engine.version", SchemaVersion: 1}}); err == nil {
		t.Fatal("probe-only parameter must not be produced by an executor")
	}
	if err := c.ValidateAdvanceDim("rebootPending"); err != nil {
		t.Fatalf("rebootPending control dim rejected: %v", err)
	}
	if err := c.ValidateAdvanceDim("not.a.dim"); err == nil {
		t.Fatal("unknown advance dim must fail")
	}
}

// TestValidatePinnedVersion proves a versioned edge resolves the pinned
// contract: a deprecated version still validates, a version absent from the
// document fails closed.
func TestValidatePinnedVersion(t *testing.T) {
	c, err := Parse([]byte(catalogDoc(
		[]string{
			paramDoc("x.param", 1, "deprecated", `,"replacedBy":2`),
			paramDoc("x.param", 2, "active", ""),
		},
		nil, nil, nil,
	)))
	if err != nil {
		t.Fatalf("multi-version catalog rejected: %v", err)
	}
	if err := c.ValidateProvides([]Contract{{ID: "x.param", SchemaVersion: 1, Type: TypeString}}); err != nil {
		t.Fatalf("deprecated pinned provides rejected: %v", err)
	}
	if err := c.ValidateRequires([]Contract{{ID: "x.param", SchemaVersion: 1}}); err != nil {
		t.Fatalf("deprecated pinned requires rejected: %v", err)
	}
	if err := c.ValidateProvides([]Contract{{ID: "x.param", SchemaVersion: 3}}); err == nil {
		t.Fatal("a version absent from the document must fail closed")
	}
	if err := c.ValidateRequires([]Contract{{ID: "x.param", SchemaVersion: 3}}); err == nil {
		t.Fatal("a version absent from the document must fail closed for requires")
	}
}

func TestParseRejectsInvalidCatalog(t *testing.T) {
	base := `{
	  "schemaVersion": 1,
	  "parameters": [{
	    "id": "db.engine.version",
	    "displayName": "Database engine version",
	    "schemaVersion": 1,
	    "type": "version",
	    "scope": "endpoint",
	    "cardinality": "per-endpoint",
	    "endpointKinds": ["sqlserver"],
	    "kind": "observed",
	    "sensitivity": "internal",
	    "owner": "seat:catalog-owner",
	    "freshness": "1h",
	    "lifecycle": "active",
	    "writeAuthority": "probe-only"
	  }],
	  "legacyDims": ["dbEngineVersion"]
	}`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("base catalog rejected: %v", err)
	}
	cases := map[string]string{
		"empty owner":       strings.Replace(base, `"owner": "seat:catalog-owner"`, `"owner": ""`, 1),
		"unknown type":      strings.Replace(base, `"type": "version"`, `"type": "vendor"`, 1),
		"no endpoint kinds": strings.Replace(base, `"endpointKinds": ["sqlserver"]`, `"endpointKinds": []`, 1),
		"bad freshness":     strings.Replace(base, `"freshness": "1h"`, `"freshness": "soon"`, 1),
		"unknown field":     strings.Replace(base, `"schemaVersion": 1`, `"schemaVersion": 1, "surprise": true`, 1),
		"replacedBy equals schemaVersion": strings.Replace(
			base, `"lifecycle": "active"`, `"lifecycle": "deprecated", "replacedBy": 1`, 1),
		"duplicate parameter version": catalogDoc(
			[]string{paramDoc("x.param", 1, "active", ""), paramDoc("x.param", 1, "deprecated", "")},
			nil, nil, nil),
		"two active versions": catalogDoc(
			[]string{paramDoc("x.param", 1, "active", ""), paramDoc("x.param", 2, "active", "")},
			nil, nil, nil),
		"alias unknown lifecycle": catalogDoc(nil,
			[]string{`"sql"`, `"net"`},
			[]string{`{"from":"sql","to":"net","lifecycle":"zombie"}`}, nil),
		"alias self": catalogDoc(nil,
			[]string{`"sql"`},
			[]string{`{"from":"sql","to":"sql","lifecycle":"active"}`}, nil),
		"alias chain": catalogDoc(nil,
			[]string{`"a"`, `"b"`, `"c"`},
			[]string{
				`{"from":"a","to":"b","lifecycle":"active"}`,
				`{"from":"b","to":"c","lifecycle":"active"}`,
			}, nil),
		"alias duplicate": catalogDoc(nil,
			[]string{`"sql"`, `"net"`},
			[]string{
				`{"from":"sql","to":"net","lifecycle":"active"}`,
				`{"from":"sql","to":"net","lifecycle":"deprecated"}`,
			}, nil),
		"alias unknown source": catalogDoc(nil,
			[]string{`"sql"`},
			[]string{`{"from":"missing","to":"sql","lifecycle":"active"}`}, nil),
		"alias unknown target": catalogDoc(nil,
			[]string{`"sql"`},
			[]string{`{"from":"sql","to":"missing","lifecycle":"active"}`}, nil),
		"alias parameter source": catalogDoc(
			[]string{paramDoc("x.param", 1, "active", ""), paramDoc("y.param", 1, "active", "")},
			nil,
			[]string{`{"from":"x.param","to":"y.param","lifecycle":"active"}`}, nil),
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
}

// TestCatalogMultiVersion is the M2.1 gate: a parameter id may repeat at
// different schemaVersions, exactly one version may be active, and both the
// active and the pinned lookup resolve deterministically.
func TestCatalogMultiVersion(t *testing.T) {
	c, err := Parse([]byte(catalogDoc(
		[]string{
			paramDoc("x.param", 1, "deprecated", `,"replacedBy":2`),
			paramDoc("x.param", 2, "active", ""),
		},
		nil, nil, nil,
	)))
	if err != nil {
		t.Fatalf("multi-version catalog rejected: %v", err)
	}
	p, ok := c.Lookup("x.param")
	if !ok || p.SchemaVersion != 2 || p.Lifecycle != LifecycleActive {
		t.Fatalf("Lookup = %+v, %v; want the active v2", p, ok)
	}
	v1, ok := c.LookupVersion("x.param", 1)
	if !ok || v1.SchemaVersion != 1 || v1.Lifecycle != LifecycleDeprecated || v1.ReplacedBy != 2 {
		t.Fatalf("LookupVersion(x, 1) = %+v, %v", v1, ok)
	}
	if _, ok := c.LookupVersion("x.param", 3); ok {
		t.Fatal("an absent version must not resolve")
	}
	if !c.KnownDim("x.param") {
		t.Fatal("an id with an active version must be a known dim")
	}
	dims := c.Dims()
	count := 0
	for _, dim := range dims {
		if dim == "x.param" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("multi-version id appears %d times in Dims: %v", count, dims)
	}

	// A deprecated-only id is not a known dim (fail closed), but its exact
	// contract still resolves.
	depOnly, err := Parse([]byte(catalogDoc(
		[]string{paramDoc("x.param", 1, "deprecated", "")}, nil, nil, nil)))
	if err != nil {
		t.Fatalf("deprecated-only catalog rejected: %v", err)
	}
	if _, ok := depOnly.Lookup("x.param"); ok {
		t.Fatal("a deprecated-only id must not resolve through Lookup")
	}
	if depOnly.KnownDim("x.param") {
		t.Fatal("a deprecated-only id must not be a known dim")
	}
	for _, dim := range depOnly.Dims() {
		if dim == "x.param" {
			t.Fatalf("deprecated-only id leaked into Dims: %v", depOnly.Dims())
		}
	}
	if _, ok := depOnly.LookupVersion("x.param", 1); !ok {
		t.Fatal("a deprecated-only version must still resolve through LookupVersion")
	}

	// Duplicate (id, schemaVersion) is rejected even when the lifecycle differs.
	if _, err := Parse([]byte(catalogDoc(
		[]string{paramDoc("x.param", 1, "active", ""), paramDoc("x.param", 1, "deprecated", "")},
		nil, nil, nil))); err == nil {
		t.Fatal("duplicate (id, schemaVersion) must be rejected")
	}

	// Two active versions of one id are rejected.
	if _, err := Parse([]byte(catalogDoc(
		[]string{paramDoc("x.param", 1, "active", ""), paramDoc("x.param", 2, "active", "")},
		nil, nil, nil))); err == nil {
		t.Fatal("two active versions of one id must be rejected")
	}
}

// TestCatalogCanonicalDigest is the M2.2 gate: whitespace and key order do not
// move the digest, a semantic change does, and the canonical document
// round-trips.
func TestCatalogCanonicalDigest(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := Digest(c)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if digest != EmbeddedVersion() {
		t.Fatalf("Digest(embedded) %s != EmbeddedVersion %s", digest, EmbeddedVersion())
	}
	if len(digest) != 64 || strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("digest %q must be 64 hex chars with no prefix", digest)
	}
	canonical, err := Canonical(c)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	round, err := Parse(canonical)
	if err != nil {
		t.Fatalf("Parse(Canonical(embedded)): %v", err)
	}
	roundDigest, err := Digest(round)
	if err != nil {
		t.Fatal(err)
	}
	if roundDigest != digest {
		t.Fatalf("canonical round-trip digest %s != %s", roundDigest, digest)
	}

	// Two serializations of the same catalog: different key order, parameter
	// order, legacy-dim order, alias order, and whitespace.
	docA := catalogDoc(
		[]string{
			paramDoc("x.param", 1, "deprecated", `,"replacedBy":2`),
			paramDoc("x.param", 2, "active", ""),
		},
		[]string{`"zeta"`, `"alpha"`},
		[]string{
			`{"from":"zeta","to":"x.param","lifecycle":"deprecated"}`,
			`{"from":"alpha","to":"x.param","lifecycle":"active"}`,
		},
		nil,
	)
	docB := `{
	  "legacyDims": ["alpha", "zeta"],
	  "parameters": [
	    {"schemaVersion": 2, "lifecycle": "active", "writeAuthority": "probe-only", "id": "x.param", "displayName": "test", "description": "test-parameter", "type": "string", "scope": "host", "cardinality": "one", "kind": "observed", "sensitivity": "internal", "owner": "seat:catalog-owner", "freshness": "1h"},
	    {"description": "test-parameter", "id": "x.param", "schemaVersion": 1, "type": "string", "scope": "host", "cardinality": "one", "kind": "observed", "sensitivity": "internal", "owner": "seat:catalog-owner", "freshness": "1h", "lifecycle": "deprecated", "replacedBy": 2, "writeAuthority": "probe-only", "displayName": "test"}
	  ],
	  "aliases": [
	    {"lifecycle": "active", "to": "x.param", "from": "alpha"},
	    {"to": "x.param", "from": "zeta", "lifecycle": "deprecated"}
	  ],
	  "schemaVersion": 1
	}`
	a, err := Parse([]byte(docA))
	if err != nil {
		t.Fatalf("docA: %v", err)
	}
	b, err := Parse([]byte(docB))
	if err != nil {
		t.Fatalf("docB: %v", err)
	}
	digestA, err := Digest(a)
	if err != nil {
		t.Fatal(err)
	}
	digestB, err := Digest(b)
	if err != nil {
		t.Fatal(err)
	}
	if digestA != digestB {
		t.Fatalf("key order/whitespace changed the digest: %s != %s", digestA, digestB)
	}
	canonicalA, err := Canonical(a)
	if err != nil {
		t.Fatal(err)
	}
	canonicalB, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonicalA, canonicalB) {
		t.Fatalf("canonical bytes differ:\n%s\n%s", canonicalA, canonicalB)
	}
	if bytes.Contains(canonicalA, []byte(" ")) || bytes.Contains(canonicalA, []byte("\n")) || bytes.Contains(canonicalA, []byte("\t")) {
		t.Fatalf("canonical document contains whitespace: %s", canonicalA)
	}
	if !bytes.Contains(canonicalA, []byte(`"aliases"`)) {
		t.Fatalf("canonical document must always emit aliases: %s", canonicalA)
	}
	if bytes.Contains(canonicalA, []byte("matcherAliases")) || bytes.Contains(canonicalA, []byte("legacyAliases")) {
		t.Fatalf("canonical document must omit the legacy alias maps: %s", canonicalA)
	}

	// A semantic change moves the digest.
	changed, err := Parse([]byte(strings.Replace(docA, `"sensitivity":"internal"`, `"sensitivity":"public"`, 1)))
	if err != nil {
		t.Fatalf("semantic change doc: %v", err)
	}
	changedDigest, err := Digest(changed)
	if err != nil {
		t.Fatal(err)
	}
	if changedDigest == digestA {
		t.Fatal("a semantic change must change the digest")
	}
}

// TestContractDigest pins the semantic contract fields: governance and display
// fields are excluded, contract fields are included.
func TestContractDigest(t *testing.T) {
	base := Parameter{
		ID:             "x.param",
		DisplayName:    "x",
		Description:    "d",
		SchemaVersion:  1,
		Type:           TypeString,
		Unit:           "u",
		Domain:         "^x$",
		Cardinality:    CardinalityOne,
		Scope:          ScopeHost,
		EndpointKinds:  []string{"b", "a"},
		Kind:           KindObserved,
		Sensitivity:    SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      LifecycleActive,
		WriteAuthority: WriteAuthorityProbeOnly,
	}
	want := ContractDigest(base)
	if len(want) != 64 {
		t.Fatalf("ContractDigest = %q, want 64 hex chars", want)
	}
	same := base
	same.Owner = "user:someone"
	same.Lifecycle = LifecycleDeprecated
	same.ReplacedBy = 2
	same.DisplayName = "renamed"
	same.Description = "other"
	same.Unit = "ms"
	same.EndpointKinds = []string{"a", "b"}
	if got := ContractDigest(same); got != want {
		t.Fatalf("governance/display fields changed the contract digest: %s != %s", got, want)
	}
	changes := map[string]func(*Parameter){
		"id":             func(p *Parameter) { p.ID = "y.param" },
		"schemaVersion":  func(p *Parameter) { p.SchemaVersion = 2 },
		"type":           func(p *Parameter) { p.Type = TypeInteger },
		"scope":          func(p *Parameter) { p.Scope = ScopeEndpoint },
		"cardinality":    func(p *Parameter) { p.Cardinality = CardinalityMany },
		"endpointKinds":  func(p *Parameter) { p.EndpointKinds = []string{"a"} },
		"sensitivity":    func(p *Parameter) { p.Sensitivity = SensitivityPublic },
		"freshness":      func(p *Parameter) { p.Freshness = "24h" },
		"domain":         func(p *Parameter) { p.Domain = "^y$" },
		"writeAuthority": func(p *Parameter) { p.WriteAuthority = WriteAuthorityExecutor },
	}
	for name, mutate := range changes {
		changed := base
		mutate(&changed)
		if got := ContractDigest(changed); got == want {
			t.Errorf("%s change did not move the contract digest", name)
		}
	}
}

// TestAliasLifecycle pins the alias document semantics: active and deprecated
// aliases resolve, retired aliases are omitted, an explicit array is
// authoritative, and an absent array derives from matcherAliases as active.
func TestAliasLifecycle(t *testing.T) {
	doc := catalogDoc(
		[]string{paramDoc("sql.shared", 1, "active", "")},
		[]string{`"sql"`, `"sqlOld"`, `"sqlRetired"`},
		[]string{
			`{"from":"sql","to":"sql.shared","lifecycle":"active"}`,
			`{"from":"sqlOld","to":"sql.shared","lifecycle":"deprecated"}`,
			`{"from":"sqlRetired","to":"sql.shared","lifecycle":"retired"}`,
		},
		nil,
	)
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("alias lifecycle catalog rejected: %v", err)
	}
	want := map[string]string{"sql": "sql.shared", "sqlOld": "sql.shared"}
	if got := c.Aliases(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Aliases = %v, want %v (a retired alias must be omitted)", got, want)
	}
	if _, ok := c.Aliases()["sqlRetired"]; ok {
		t.Fatal("a retired alias must not resolve")
	}
	// sqlRetired is still a declared legacy dim, but the alias never resolves;
	// a predicate spelling that is not independently a dim would be unknown.
	if !c.KnownDim("sqlRetired") {
		t.Fatal("a declared legacy dim stays known even when its alias is retired")
	}
	entries := c.AliasEntries()
	if len(entries) != 3 || entries[2].Lifecycle != AliasLifecycleRetired {
		t.Fatalf("AliasEntries = %+v, want the retired entry retained for display", entries)
	}
	canonical, err := Canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(canonical, []byte(`"lifecycle":"retired"`)) {
		t.Fatalf("canonical document must retain the retired lifecycle: %s", canonical)
	}

	// An explicit empty array is authoritative: the legacy matcherAliases map
	// must not resurrect an alias.
	authoritativeEmpty := `{"schemaVersion":1,"parameters":[` + paramDoc("sql.shared", 1, "active", "") +
		`],"legacyDims":["sql"],"aliases":[],"matcherAliases":{"sql":"sql.shared"}}`
	empty, err := Parse([]byte(authoritativeEmpty))
	if err != nil {
		t.Fatalf("authoritative empty aliases rejected: %v", err)
	}
	if got := empty.Aliases(); len(got) != 0 {
		t.Fatalf("authoritative empty aliases fell back to matcherAliases: %v", got)
	}
	emptyCanonical, err := Canonical(empty)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(emptyCanonical, []byte(`"aliases":[]`)) {
		t.Fatalf("canonical must emit an empty aliases array: %s", emptyCanonical)
	}
	if bytes.Contains(emptyCanonical, []byte("matcherAliases")) {
		t.Fatalf("canonical must omit matcherAliases: %s", emptyCanonical)
	}

	// An absent array derives from matcherAliases with lifecycle active.
	derivedDoc := `{"schemaVersion":1,"parameters":[` + paramDoc("sql.shared", 1, "active", "") +
		`],"legacyDims":["sql"],"matcherAliases":{"sql":"sql.shared"}}`
	derived, err := Parse([]byte(derivedDoc))
	if err != nil {
		t.Fatalf("derived aliases rejected: %v", err)
	}
	if got := derived.Aliases(); !reflect.DeepEqual(got, map[string]string{"sql": "sql.shared"}) {
		t.Fatalf("derived Aliases = %v", got)
	}
	derivedEntries := derived.AliasEntries()
	if len(derivedEntries) != 1 || derivedEntries[0].Lifecycle != AliasLifecycleActive {
		t.Fatalf("derived alias lifecycle = %+v, want active", derivedEntries)
	}
}

func TestEmbeddedVersionIsCanonicalDigest(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	v := EmbeddedVersion()
	if len(v) != 64 {
		t.Fatalf("version = %q, want 64 hex chars", v)
	}
	if v != CanonicalDigest(c) {
		t.Fatalf("EmbeddedVersion = %q, want the canonical digest %q", v, CanonicalDigest(c))
	}
	if len(c.Dims()) == 0 {
		t.Fatal("catalog vocabulary is empty")
	}
}

// TestC5BaselineEmbeddedCatalog pins the embedded catalog document digest and
// the vocabulary it projects. M2 regenerated the floor deliberately (canonical
// digest + seat:catalog-owner); SR4 migrated the floor to v2 and is the second
// intentional bump (the v1 twins keep their contract digests). A later
// intentional floor bump must update this golden and record why.
func TestC5BaselineEmbeddedCatalog(t *testing.T) {
	const wantVersion = "51e5bb6f5a58306eab929fd204a031bd677aec1b949f8ea2f27f6e7ff1052a3c"
	if got := EmbeddedVersion(); got != wantVersion {
		t.Fatalf("embedded catalog version %s != baseline %s", got, wantVersion)
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	wantDims := []string{
		"addon", "agent", "app.config.counter", "app.registry.build", "app.version.line",
		"appNet", "db.engine.version", "dbEngineVersion", "dotnetAspNetHost", "entryApplied",
		"licenseModule", "net", "net.shared", "os.build", "os.hostname", "sql", "sql.shared",
		"sqlArtifactHash", "windowsVersion",
	}
	if got := c.Dims(); !reflect.DeepEqual(got, wantDims) {
		t.Fatalf("catalog dims drift:\n got %v\nwant %v", got, wantDims)
	}
	wantAliases := map[string]string{"net": "net.shared", "sql": "sql.shared"}
	if got := c.Aliases(); !reflect.DeepEqual(got, wantAliases) {
		t.Fatalf("catalog aliases drift:\n got %v\nwant %v", got, wantAliases)
	}
	wantEntries := []Alias{
		{From: "net", To: "net.shared", Lifecycle: AliasLifecycleActive},
		{From: "sql", To: "sql.shared", Lifecycle: AliasLifecycleActive},
	}
	if got := c.AliasEntries(); !reflect.DeepEqual(got, wantEntries) {
		t.Fatalf("catalog alias lifecycles drift:\n got %+v\nwant %+v", got, wantEntries)
	}
	p, ok := c.Lookup("db.engine.version")
	if !ok || p.Owner != "seat:catalog-owner" {
		t.Fatalf("db.engine.version owner = %+v, want seat:catalog-owner", p)
	}
}
