package paramcatalog

import (
	"strings"
	"testing"
)

func sr1Int64(v int64) *int64 { return &v }
func sr1Int(v int) *int       { return &v }

func sr1Param(id string, digestVersion int, typ string) Parameter {
	return Parameter{
		ID:             id,
		DisplayName:    id,
		Description:    "SR1 test contract",
		SchemaVersion:  1,
		DigestVersion:  digestVersion,
		Type:           typ,
		Scope:          ScopeHost,
		Cardinality:    CardinalityOne,
		Kind:           KindObserved,
		Sensitivity:    SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      LifecycleActive,
		WriteAuthority: WriteAuthorityProbeOnly,
	}
}

func sr1V2(id, typ string) Parameter {
	p := sr1Param(id, DigestVersionV2, typ)
	p.SchemaVersion = 2
	return p
}

func sr1Catalog(params ...Parameter) *Catalog {
	return &Catalog{
		SchemaVersion: SchemaVersionV2,
		Parameters:    params,
		LegacyDims:    []string{},
		AliasList:     []Alias{},
	}
}

func sr1CanonicalParse(t *testing.T, c *Catalog) (*Catalog, []byte) {
	t.Helper()
	raw, err := Canonical(c)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse canonical: %v", err)
	}
	return parsed, raw
}

func TestSR1ParseV2(t *testing.T) {
	v1 := sr1Param("sr.v1", 0, TypeString)
	v1.Domain = "^x$"
	v1.ConceptRefs = []ConceptRef{{System: "docs", ID: "v1", URL: "https://example.test/v1"}}
	v1.Examples = []any{"x"}

	v2 := sr1V2("sr.v2", TypeInteger)
	v2.Constraints = &Constraints{Min: sr1Int64(0), Max: sr1Int64(100)}
	v2.Unit = "By"
	v2.ConceptRefs = []ConceptRef{
		{System: "z", ID: "second"},
		{System: "a", ID: "first"},
	}
	v2.Examples = []any{1, 2}

	c := sr1Catalog(v2, v1)
	parsed, raw := sr1CanonicalParse(t, c)
	if parsed.SchemaVersion != SchemaVersionV2 {
		t.Fatalf("schemaVersion = %d, want 2", parsed.SchemaVersion)
	}
	gotV2, ok := parsed.LookupVersion("sr.v2", 2)
	if !ok {
		t.Fatal("sr.v2@2 missing")
	}
	if gotV2.DigestVersion != DigestVersionV2 || gotV2.Unit != "By" ||
		gotV2.Constraints == nil || *gotV2.Constraints.Max != 100 {
		t.Fatalf("sr.v2 contract = %+v", gotV2)
	}
	if gotV2.ConceptRefs[0].System != "a" || gotV2.ConceptRefs[1].System != "z" {
		t.Fatalf("conceptRefs were not canonicalized: %+v", gotV2.ConceptRefs)
	}
	gotV1, ok := parsed.LookupVersion("sr.v1", 1)
	if !ok {
		t.Fatal("sr.v1@1 missing")
	}
	if gotV1.DigestVersion != 0 || gotV1.Domain != "^x$" || len(gotV1.ConceptRefs) != 1 {
		t.Fatalf("v1 contract = %+v", gotV1)
	}
	for _, want := range []string{`"digestVersion":2`, `"constraints"`, `"unit":"By"`, `"conceptRefs"`, `"examples"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("canonical document missing %s: %s", want, raw)
		}
	}
	if strings.Contains(string(raw), `"digestVersion":1`) {
		t.Fatalf("canonical document emitted digestVersion 1: %s", raw)
	}
	again, err := Canonical(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(raw) {
		t.Fatalf("canonical is not idempotent:\n%s\n%s", raw, again)
	}
	digestC, err := Digest(c)
	if err != nil {
		t.Fatal(err)
	}
	digestParsed, err := Digest(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if digestC != digestParsed {
		t.Fatalf("digest not stable: %s != %s", digestC, digestParsed)
	}
}

func TestSR1V1DocumentRejectsV2Fields(t *testing.T) {
	cases := []struct {
		name  string
		param func() Parameter
		want  string
	}{
		{"digestVersion", func() Parameter {
			p := sr1Param("sr.v1.dv", DigestVersionV2, TypeString)
			return p
		}, "document schemaVersion 1 does not allow v2 fields"},
		{"constraints", func() Parameter {
			p := sr1Param("sr.v1.constraints", 0, TypeString)
			p.Constraints = &Constraints{MinLength: sr1Int(1)}
			return p
		}, "document schemaVersion 1 does not allow v2 fields"},
		{"conceptRefs", func() Parameter {
			p := sr1Param("sr.v1.refs", 0, TypeString)
			p.ConceptRefs = []ConceptRef{{System: "docs", ID: "x"}}
			return p
		}, "document schemaVersion 1 does not allow v2 fields"},
		{"examples", func() Parameter {
			p := sr1Param("sr.v1.examples", 0, TypeString)
			p.Examples = []any{"x"}
			return p
		}, "document schemaVersion 1 does not allow v2 fields"},
	}
	for _, tc := range cases {
		c := &Catalog{SchemaVersion: SchemaVersionV1, Parameters: []Parameter{tc.param()}, LegacyDims: []string{}, AliasList: []Alias{}}
		_, err := Canonical(c)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}

	// An explicit digestVersion 1 is allowed and normalized to absent.
	p := sr1Param("sr.v1.explicit", DigestVersionV1, TypeString)
	c := &Catalog{SchemaVersion: SchemaVersionV1, Parameters: []Parameter{p}, LegacyDims: []string{}, AliasList: []Alias{}}
	raw, err := Canonical(c)
	if err != nil {
		t.Fatalf("explicit digestVersion 1 rejected: %v", err)
	}
	if strings.Contains(string(raw), `"digestVersion"`) {
		t.Fatalf("canonical v1 document emitted digestVersion: %s", raw)
	}
}

func TestSR1ConstraintMatrix(t *testing.T) {
	intParam := func() Parameter {
		p := sr1V2("sr.int", TypeInteger)
		p.Constraints = &Constraints{Min: sr1Int64(0), Max: sr1Int64(10)}
		p.Unit = "By"
		return p
	}
	versionParam := func() Parameter {
		p := sr1V2("sr.version", TypeVersion)
		p.Constraints = &Constraints{Pattern: `^\d+\.\d+$`}
		return p
	}
	stringParam := func() Parameter {
		p := sr1V2("sr.string", TypeString)
		p.Constraints = &Constraints{MinLength: sr1Int(1), MaxLength: sr1Int(8), Pattern: `^[a-z]+$`, Format: FormatHostname}
		return p
	}
	enumParam := func() Parameter {
		p := sr1V2("sr.enum", TypeEnum)
		p.Constraints = &Constraints{Values: []string{"a", "b"}}
		return p
	}
	durationParam := func() Parameter {
		p := sr1V2("sr.duration", TypeDuration)
		p.Constraints = &Constraints{MinDuration: "1s", MaxDuration: "1h"}
		return p
	}
	boolParam := func() Parameter { return sr1V2("sr.bool", TypeBoolean) }
	jsonParam := func() Parameter { return sr1V2("sr.json", TypeJSON) }

	valid := []Parameter{intParam(), versionParam(), stringParam(), enumParam(), durationParam(), boolParam(), jsonParam()}
	for _, p := range valid {
		if err := ValidateParameter(p); err != nil {
			t.Errorf("valid %s rejected: %v", p.ID, err)
		}
	}

	cases := []struct {
		name  string
		param Parameter
		want  string
	}{
		{"integer pattern", func() Parameter { p := intParam(); p.Constraints.Pattern = "^x$"; return p }(), "not allowed for type"},
		{"integer min greater", func() Parameter { p := intParam(); p.Constraints.Min = sr1Int64(11); return p }(), "greater than max"},
		{"integer unknown unit", func() Parameter { p := intParam(); p.Unit = "sec"; return p }(), "not a known UCUM code"},
		{"string min greater", func() Parameter { p := stringParam(); p.Constraints.MinLength = sr1Int(9); return p }(), "greater than maxLength"},
		{"string unknown format", func() Parameter { p := stringParam(); p.Constraints.Format = "email"; return p }(), "not one of"},
		{"enum missing values", func() Parameter { p := enumParam(); p.Constraints = nil; return p }(), "constraints.values required"},
		{"enum empty values", func() Parameter { p := enumParam(); p.Constraints.Values = []string{}; return p }(), "constraints.values required"},
		{"enum duplicate values", func() Parameter { p := enumParam(); p.Constraints.Values = []string{"a", "a"}; return p }(), "duplicate"},
		{"boolean constraints", func() Parameter { p := boolParam(); p.Constraints = &Constraints{Min: sr1Int64(0)}; return p }(), "not allowed for type"},
		{"boolean empty values", func() Parameter { p := boolParam(); p.Constraints = &Constraints{Values: []string{}}; return p }(), "not allowed for type"},
		{"duration min greater", func() Parameter { p := durationParam(); p.Constraints.MinDuration = "2h"; return p }(), "greater than maxDuration"},
		{"duration unit", func() Parameter { p := durationParam(); p.Unit = "s"; return p }(), "only allowed for type"},
		{"json unit", func() Parameter { p := jsonParam(); p.Unit = "By"; return p }(), "only allowed for type"},
		{"json constraints", func() Parameter { p := jsonParam(); p.Constraints = &Constraints{Min: sr1Int64(0)}; return p }(), "not allowed for type"},
		{"v1 constraints", func() Parameter {
			p := sr1Param("sr.v1c", 0, TypeString)
			p.Constraints = &Constraints{MinLength: sr1Int(1)}
			return p
		}(), "digestVersion 2 required"},
		{"v2 domain", func() Parameter { p := intParam(); p.Domain = "^x$"; return p }(), "domain is deprecated"},
		{"unknown digest version", func() Parameter { p := intParam(); p.DigestVersion = 3; return p }(), "not supported"},
		{"v2 missing type", func() Parameter { p := sr1V2("sr.notype", ""); return p }(), "is not one of"},
		{"concept refs duplicate", func() Parameter {
			p := intParam()
			p.ConceptRefs = []ConceptRef{{System: "s", ID: "i"}, {System: "s", ID: "i"}}
			return p
		}(), "duplicate"},
		{"concept refs bad url", func() Parameter {
			p := intParam()
			p.ConceptRefs = []ConceptRef{{System: "s", ID: "i", URL: "ftp://example.test"}}
			return p
		}(), "http or https"},
		{"example invalid", func() Parameter { p := intParam(); p.Examples = []any{11}; return p }(), "examples[0]"},
	}
	for _, tc := range cases {
		err := ValidateParameter(tc.param)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestSR1UnitCatalog(t *testing.T) {
	for _, code := range []string{"1", "s", "ms", "min", "h", "d", "By", "KiBy", "MiBy", "GiBy", "%"} {
		if _, ok := LookupUnit(code); !ok {
			t.Errorf("known unit %q missing", code)
		}
	}
	if _, ok := LookupUnit("sec"); ok {
		t.Fatal("unknown unit sec resolved")
	}
	units := Units()
	for i := 1; i < len(units); i++ {
		if units[i-1].Code > units[i].Code {
			t.Fatalf("Units not sorted: %v", units)
		}
	}
	v1 := sr1Param("sr.v1.unit", 0, TypeString)
	v1.Unit = "anything"
	if err := ValidateParameter(v1); err != nil {
		t.Fatalf("v1 free-text unit rejected: %v", err)
	}
}

func TestSR1ValueValidation(t *testing.T) {
	intParam := sr1V2("sr.int", TypeInteger)
	intParam.Constraints = &Constraints{Min: sr1Int64(0), Max: sr1Int64(10)}
	stringParam := sr1V2("sr.string", TypeString)
	stringParam.Constraints = &Constraints{MinLength: sr1Int(2), MaxLength: sr1Int(4), Pattern: `^[a-z]+$`}
	hostname := sr1V2("sr.host", TypeString)
	hostname.Constraints = &Constraints{Format: FormatHostname}
	uri := sr1V2("sr.uri", TypeString)
	uri.Constraints = &Constraints{Format: FormatURI}
	semver := sr1V2("sr.semver", TypeString)
	semver.Constraints = &Constraints{Format: FormatSemver}
	enum := sr1V2("sr.enum", TypeEnum)
	enum.Constraints = &Constraints{Values: []string{"a", "b"}}
	duration := sr1V2("sr.duration", TypeDuration)
	duration.Constraints = &Constraints{MinDuration: "1s", MaxDuration: "1h"}
	version := sr1V2("sr.version", TypeVersion)
	version.Constraints = &Constraints{Pattern: `^\d+\.\d+$`}
	boolParam := sr1V2("sr.bool", TypeBoolean)
	jsonParam := sr1V2("sr.json", TypeJSON)

	cases := []struct {
		name  string
		param Parameter
		value any
		want  string
	}{
		{"integer valid", intParam, 5, ""},
		{"integer below", intParam, -1, "below minimum"},
		{"integer above", intParam, 11, "above maximum"},
		{"string valid", stringParam, "abc", ""},
		{"string short", stringParam, "a", "below minimum"},
		{"string long", stringParam, "abcde", "above maximum"},
		{"string pattern", stringParam, "ABC", "does not match"},
		{"hostname valid", hostname, "host-1.example.com", ""},
		{"hostname invalid", hostname, "-bad.example", "not a valid hostname"},
		{"uri valid", uri, "https://example.test/path", ""},
		{"uri invalid", uri, "not a uri", "not a valid URI"},
		{"semver valid", semver, "1.2.3-rc.1+build", ""},
		{"semver invalid", semver, "1.2", "not a valid semantic version"},
		{"enum valid", enum, "a", ""},
		{"enum invalid", enum, "c", "not one of"},
		{"duration valid", duration, "30m", ""},
		{"duration below", duration, "500ms", "below minimum"},
		{"duration above", duration, "2h", "above maximum"},
		{"version valid", version, "1.2", ""},
		{"version invalid", version, "1", "does not match"},
		{"boolean valid", boolParam, true, ""},
		{"boolean invalid", boolParam, "true", "not a boolean"},
		{"json any", jsonParam, map[string]any{"a": 1}, ""},
	}
	for _, tc := range cases {
		err := ValidateValue(tc.param, tc.value)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestSR1ContractDigestV2(t *testing.T) {
	base := sr1V2("sr.digest", TypeInteger)
	base.Constraints = &Constraints{Min: sr1Int64(0), Max: sr1Int64(10)}
	base.Unit = "By"
	base.Kind = KindObserved
	base.ConceptRefs = []ConceptRef{{System: "docs", ID: "digest"}}
	base.Examples = []any{1}
	want := ContractDigest(base)
	if len(want) != 64 {
		t.Fatalf("digest = %q, want 64 hex chars", want)
	}
	same := base
	same.DisplayName = "renamed"
	same.Description = "other"
	same.Owner = "user:someone"
	same.Lifecycle = LifecycleDeprecated
	same.ReplacedBy = 3
	same.ConceptRefs = []ConceptRef{{System: "other", ID: "ref"}}
	same.Examples = []any{2, 3}
	if got := ContractDigest(same); got != want {
		t.Fatalf("metadata changed the v2 contract digest: %s != %s", got, want)
	}
	for name, mutate := range map[string]func(*Parameter){
		"kind":        func(p *Parameter) { p.Kind = KindDerived },
		"unit":        func(p *Parameter) { p.Unit = "KiBy" },
		"constraints": func(p *Parameter) { p.Constraints.Max = sr1Int64(11) },
	} {
		changed := base
		mutate(&changed)
		if got := ContractDigest(changed); got == want {
			t.Errorf("%s change did not move the v2 contract digest", name)
		}
	}
}
