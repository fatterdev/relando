package matcher_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
)

func TestRelevantUnknownClauses(t *testing.T) {
	state := matcher.DimMap{"licenseModule": "current", "sql.shared": 51}

	// A false all-branch cannot be flipped by windowsVersion: only the other
	// any-branch (db.engine.version) is relevant.
	doc := anyOf(
		all(cl("windowsVersion", "eq", "10.0"), cl("licenseModule", "eq", "legacy")),
		cl("db.engine.version", "gte", "15.0"),
	)
	clauses, err := matcher.RelevantUnknownClauses(doc, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 1 || clauses[0].Dim != "db.engine.version" {
		t.Fatalf("clauses = %+v, want only db.engine.version", clauses)
	}

	// Both unknown inputs of an all-group can still flip the outcome.
	doc = all(cl("windowsVersion", "eq", "10.0"), cl("db.engine.version", "gte", "15.0"))
	clauses, err = matcher.RelevantUnknownClauses(doc, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 2 {
		t.Fatalf("clauses = %+v, want both unknown clauses", clauses)
	}

	// Polarity does not prune a relevant unknown.
	doc = not(cl("db.engine.version", "eq", "16.0"))
	clauses, err = matcher.RelevantUnknownClauses(doc, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 1 || clauses[0].Dim != "db.engine.version" {
		t.Fatalf("clauses = %+v, want the negated unknown", clauses)
	}

	// A true any-branch determines the outcome; nothing is relevant.
	doc = anyOf(cl("db.engine.version", "gte", "15.0"), cl("sql.shared", "eq", 51))
	clauses, err = matcher.RelevantUnknownClauses(doc, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 0 {
		t.Fatalf("clauses = %+v, want none", clauses)
	}

	// Legacy v1 root {all, any}: a false any-branch makes the document false
	// regardless of the unknown all-branch.
	legacy := matcher.PredicateDoc{
		All: []matcher.Expr{cl("db.engine.version", "gte", "15.0")},
		Any: []matcher.Expr{cl("licenseModule", "eq", "legacy")},
	}
	clauses, err = matcher.RelevantUnknownClauses(legacy, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 0 {
		t.Fatalf("legacy root clauses = %+v, want none", clauses)
	}
	legacy.Any = []matcher.Expr{cl("windowsVersion", "eq", "10.0")}
	clauses, err = matcher.RelevantUnknownClauses(legacy, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(clauses) != 2 {
		t.Fatalf("legacy root clauses = %+v, want both unknown branches", clauses)
	}
}

func TestEvalTriState(t *testing.T) {
	state := matcher.DimMap{
		"sql.shared":   51.0,
		"entryApplied": []string{"base"},
	}
	cases := []struct {
		name   string
		doc    matcher.PredicateDoc
		want   matcher.Truth
		reason string
	}{
		{"known true", all(cl("sql.shared", "eq", 51)), matcher.TruthTrue, ""},
		{"known false", all(cl("sql.shared", "eq", 52)), matcher.TruthFalse, ""},
		{"missing dimension", all(cl("net.shared", "eq", 7)), matcher.TruthUnknown, "unknown dimension net.shared"},
		{"not missing stays unknown", not(cl("net.shared", "eq", 7)), matcher.TruthUnknown, "unknown dimension net.shared"},
		{"not true", not(cl("sql.shared", "eq", 51)), matcher.TruthFalse, ""},
		{"not false", not(cl("sql.shared", "eq", 52)), matcher.TruthTrue, ""},
		{"double not", not(not(cl("sql.shared", "eq", 51))), matcher.TruthTrue, ""},
		{"all false beats unknown", all(cl("sql.shared", "eq", 52), cl("net.shared", "eq", 7)), matcher.TruthFalse, ""},
		{"all unknown", all(cl("sql.shared", "eq", 51), cl("net.shared", "eq", 7)), matcher.TruthUnknown, "unknown dimension net.shared"},
		{"any true beats unknown", anyOf(cl("net.shared", "eq", 7), cl("sql.shared", "eq", 51)), matcher.TruthTrue, ""},
		{"any unknown", anyOf(cl("net.shared", "eq", 7), cl("sql.shared", "eq", 52)), matcher.TruthUnknown, "unknown dimension net.shared"},
		{"empty all is true", all(), matcher.TruthTrue, ""},
		{"empty root any is no constraint", anyOf(), matcher.TruthTrue, ""},
		{"nested empty any is false", all(anyOf()), matcher.TruthFalse, ""},
		{"empty document is true", matcher.PredicateDoc{}, matcher.TruthTrue, ""},
		{"entryApplied absence is known", all(cl("entryApplied", "eq", "missing")), matcher.TruthFalse, ""},
		{"entryApplied neq absence is true", all(cl("entryApplied", "neq", "missing")), matcher.TruthTrue, ""},
		{"not entryApplied eq", not(cl("entryApplied", "eq", "base")), matcher.TruthFalse, ""},
		{"not entryApplied neq", not(cl("entryApplied", "neq", "base")), matcher.TruthTrue, ""},
		{"not entryApplied in", not(cl("entryApplied", "in", []any{"base", "other"})), matcher.TruthFalse, ""},
		{"not ordered", not(cl("sql.shared", "lt", 50)), matcher.TruthTrue, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason, err := matcher.EvalExpr(tc.doc, state)
			if err != nil {
				t.Fatalf("EvalExpr: %v", err)
			}
			if got != tc.want {
				t.Fatalf("truth=%s want=%s (reason=%q)", got, tc.want, reason)
			}
			if tc.reason != "" && reason != tc.reason {
				t.Fatalf("reason=%q want=%q", reason, tc.reason)
			}
		})
	}
}

func TestLegacyAllAnyRootSemantics(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51.0}
	cases := []struct {
		name string
		doc  matcher.PredicateDoc
		want matcher.Truth
	}{
		{"all and any", matcher.Expr{
			All: []matcher.Expr{cl("sql.shared", "eq", 51)},
			Any: []matcher.Expr{cl("sql.shared", "eq", 52)},
		}, matcher.TruthFalse},
		{"empty any is no constraint", matcher.Expr{
			All: []matcher.Expr{cl("sql.shared", "eq", 51)},
			Any: []matcher.Expr{},
		}, matcher.TruthTrue},
		{"empty all with any", matcher.Expr{
			All: []matcher.Expr{},
			Any: []matcher.Expr{cl("sql.shared", "eq", 52)},
		}, matcher.TruthFalse},
		{"both empty", matcher.Expr{All: []matcher.Expr{}, Any: []matcher.Expr{}}, matcher.TruthTrue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := matcher.EvalExpr(tc.doc, state)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("truth=%s want=%s", got, tc.want)
			}
		})
	}
}

func TestEntryDependenciesPolarity(t *testing.T) {
	cases := []struct {
		name string
		doc  matcher.PredicateDoc
		want []string
	}{
		{"eq", all(cl("entryApplied", "eq", "a")), []string{"a"}},
		{"in", all(cl("entryApplied", "in", []any{"a", "b"})), []string{"a", "b"}},
		{"neq is not a dependency", all(cl("entryApplied", "neq", "a")), nil},
		{"not eq is negative", not(cl("entryApplied", "eq", "a")), nil},
		{"not in is negative", not(cl("entryApplied", "in", []any{"a", "b"})), nil},
		{"not neq is positive", not(cl("entryApplied", "neq", "a")), []string{"a"}},
		{"double not eq", not(not(cl("entryApplied", "eq", "a"))), []string{"a"}},
		{"double not neq", not(not(cl("entryApplied", "neq", "a"))), nil},
		{"not any", not(anyOf(cl("entryApplied", "eq", "a"), cl("entryApplied", "neq", "b"))), []string{"b"}},
		{"not all", not(all(cl("entryApplied", "eq", "a"), cl("entryApplied", "neq", "b"))), []string{"b"}},
		{"non entryApplied ignored", all(cl("sql.shared", "eq", 51)), nil},
		{"deduped", all(cl("entryApplied", "eq", "a"), cl("entryApplied", "in", []any{"a", "b"})), []string{"a", "b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := matcher.EntryDependencies(tc.doc)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v want %v", got, tc.want)
				}
			}
		})
	}
}

func TestValidateRecursivePredicate(t *testing.T) {
	valid := []string{
		`{}`,
		`{"all":[]}`,
		`{"any":[]}`,
		`{"all":[],"any":[]}`,
		`{"all":[{"dim":"sql.shared","op":"eq","value":51}]}`,
		`{"not":{"all":[{"dim":"sql.shared","op":"eq","value":51}]}}`,
		`{"all":[{"not":{"any":[{"dim":"sql.shared","op":"eq","value":51}]}}]}`,
	}
	for _, raw := range valid {
		if err := matcher.ValidatePredicate(json.RawMessage(raw)); err != nil {
			t.Fatalf("valid %s: %v", raw, err)
		}
	}

	invalid := map[string]string{
		"unknown key":          `{"foo":1}`,
		"unknown nested key":   `{"all":[{"dim":"sql.shared","op":"eq","value":1,"foo":2}]}`,
		"not list":             `{"not":[]}`,
		"not null":             `{"not":null}`,
		"not with sibling":     `{"not":{"all":[]},"any":[]}`,
		"clause with group":    `{"dim":"sql.shared","op":"eq","value":1,"all":[]}`,
		"nested mixed groups":  `{"all":[{"all":[],"any":[]}]}`,
		"bad in value":         `{"all":[{"dim":"sql.shared","op":"in","value":"x"}]}`,
		"unknown dim":          `{"all":[{"dim":"unknown","op":"eq","value":1}]}`,
		"unknown op":           `{"all":[{"dim":"sql.shared","op":"nope","value":1}]}`,
		"missing dim":          `{"all":[{"op":"eq","value":1}]}`,
		"missing op":           `{"all":[{"dim":"sql.shared","value":1}]}`,
		"entryApplied ordered": `{"all":[{"dim":"entryApplied","op":"lt","value":"a"}]}`,
		"top-level array":      `[]`,
		"clause scalar":        `42`,
	}
	for name, raw := range invalid {
		if err := matcher.ValidatePredicate(json.RawMessage(raw)); err == nil {
			t.Fatalf("%s: expected fail-closed for %s", name, raw)
		}
	}
}

func TestValidateDepthAndNodeLimits(t *testing.T) {
	doc := cl("sql.shared", "eq", 51)
	for i := 0; i < 17; i++ {
		doc = matcher.NotOf(doc)
	}
	if err := matcher.ValidateExpr(doc); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected depth error, got %v", err)
	}

	children := make([]matcher.Expr, 0, 257)
	for i := 0; i < 257; i++ {
		children = append(children, cl("sql.shared", "eq", i))
	}
	if err := matcher.ValidateExpr(matcher.AllOf(children...)); err == nil || !strings.Contains(err.Error(), "nodes") {
		t.Fatalf("expected node limit error, got %v", err)
	}
}

func TestIsEmptyExpr(t *testing.T) {
	cases := []struct {
		name string
		doc  matcher.PredicateDoc
		want bool
	}{
		{"empty document", matcher.PredicateDoc{}, true},
		{"empty all", all(), true},
		{"root empty any", anyOf(), true},
		{"nested empty any is false", all(anyOf()), false},
		{"clause", all(cl("sql.shared", "eq", 51)), false},
		{"not is never empty", not(all()), false},
		{"nested empty all", all(all()), true},
		{"any with empty all is true", anyOf(all()), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matcher.IsEmptyExpr(tc.doc); got != tc.want {
				t.Fatalf("IsEmptyExpr=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestMarshalNotAnyShape(t *testing.T) {
	doc := not(anyOf(
		cl("windowsVersion", "lt", "10.0.19041"),
		cl("licenseModule", "eq", "legacy"),
	))
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	notObj, ok := m["not"].(map[string]any)
	if !ok {
		t.Fatalf("not node shape: %s", raw)
	}
	if _, ok := notObj["any"].([]any); !ok {
		t.Fatalf("not.any must be an array, got %T in %s", notObj["any"], raw)
	}
}

func TestPredicateJSONRoundTrip(t *testing.T) {
	doc := not(anyOf(
		cl("windowsVersion", "lt", "10.0.19041"),
		cl("licenseModule", "eq", "legacy"),
	))
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var back matcher.PredicateDoc
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	state := matcher.DimMap{"windowsVersion": "10.0.19045", "licenseModule": "current"}
	got, _, err := matcher.EvalExpr(back, state)
	if err != nil {
		t.Fatal(err)
	}
	if got != matcher.TruthTrue {
		t.Fatalf("round-trip truth=%s want=true (json=%s)", got, raw)
	}
}

func TestPredicateVersionGate(t *testing.T) {
	for _, v := range []int{0, 1, matcher.PredicateSchemaVersion} {
		if err := matcher.ValidatePredicateVersion(v); err != nil {
			t.Fatalf("version %d must be supported: %v", v, err)
		}
	}
	if err := matcher.ValidatePredicateVersion(matcher.PredicateSchemaVersion + 1); err == nil {
		t.Fatal("expected newer version to fail closed")
	}

	entry := matcher.Entry{
		ID: "future", Family: "sql", Rev: 1, Offer: "always", Start: "unattended",
		SchemaVersion: matcher.PredicateSchemaVersion + 1,
		When:          all(cl("sql.shared", "eq", 51)),
	}
	res, err := matcher.BuildPlan(matcher.DimMap{"sql.shared": 51.0}, []matcher.Entry{entry}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 0 {
		t.Fatalf("unsupported schemaVersion must not plan: %v", stepIDs(res))
	}
	if len(res.Ineligible) != 1 || !strings.Contains(res.Ineligible[0].Reason, "schemaVersion") {
		t.Fatalf("expected schemaVersion ineligible reason, got %#v", res.Ineligible)
	}
}
