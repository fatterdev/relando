package matcher_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// TestGeneratedVocabularyMatchesCatalog is the C1/D10 gate: every catalogued
// dim is accepted by the matcher, every legacy dim remains accepted, and the
// generated version is the catalog hash.
func TestGeneratedVocabularyMatchesCatalog(t *testing.T) {
	c, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if matcher.VocabularyVersion != paramcatalog.EmbeddedVersion() {
		t.Fatalf("matcher vocabulary version %s != catalog %s (run go generate ./pkg/matcher)",
			matcher.VocabularyVersion, paramcatalog.EmbeddedVersion())
	}
	for _, dim := range c.Dims() {
		doc := map[string]any{"dim": dim, "op": "eq", "value": "x"}
		raw, _ := json.Marshal(doc)
		if err := matcher.ValidatePredicate(raw); err != nil {
			t.Errorf("catalog dim %q rejected by matcher: %v", dim, err)
		}
	}
	raw, _ := json.Marshal(map[string]any{"dim": "not.a.parameter", "op": "eq", "value": "x"})
	if err := matcher.ValidatePredicate(raw); err == nil {
		t.Fatal("unknown dim must fail closed")
	}
}

// TestLegacyAliasDoesNotResolveCanonical proves the bridge choice: a legacy
// dbEngineVersion value does not satisfy a canonical db.engine.version clause.
func TestLegacyAliasDoesNotResolveCanonical(t *testing.T) {
	doc := matcher.ClauseExpr(matcher.Clause{Dim: "db.engine.version", Op: "eq", Value: "16.0.4125.3"})
	truth, reason, err := matcher.EvalExpr(doc, matcher.DimMap{"dbEngineVersion": "16.0.4125.3"})
	if err != nil {
		t.Fatal(err)
	}
	if truth != matcher.TruthUnknown {
		t.Fatalf("truth = %s (%s), want unknown; a stale legacy seed must not satisfy the canonical dim", truth, reason)
	}
	truth, _, err = matcher.EvalExpr(doc, matcher.DimMap{
		"db.engine.version": "16.0.4125.3",
		"dbEngineVersion":   "15.0.2000.5",
	})
	if err != nil {
		t.Fatal(err)
	}
	if truth != matcher.TruthTrue {
		t.Fatalf("truth = %s, want true from the canonical dim", truth)
	}
}

// TestDefaultVocabularyMatchesGenerated is the M1.1 gate: the explicit floor
// vocabulary is exactly the generated catalog projection.
func TestDefaultVocabularyMatchesGenerated(t *testing.T) {
	c, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	floor := matcher.DefaultVocabulary()
	if floor.Version() != matcher.VocabularyVersion {
		t.Fatalf("DefaultVocabulary version %q != VocabularyVersion %q", floor.Version(), matcher.VocabularyVersion)
	}
	if !reflect.DeepEqual(floor.Dims(), c.Dims()) {
		t.Fatalf("floor dims drift:\n got %v\nwant %v", floor.Dims(), c.Dims())
	}
	if !reflect.DeepEqual(floor.Aliases(), c.Aliases()) {
		t.Fatalf("floor aliases drift:\n got %v\nwant %v", floor.Aliases(), c.Aliases())
	}
	for _, dim := range c.Dims() {
		if !floor.Knows(dim) {
			t.Errorf("floor does not know catalog dim %q", dim)
		}
	}
	if floor.Knows("not.a.parameter") {
		t.Fatal("floor must not know an unknown dim")
	}
}

// TestVocabularyInjection proves the seam before M2 relies on it: a vocabulary
// with an extra dim validates, evaluates and plans a predicate the floor
// rejects.
func TestVocabularyInjection(t *testing.T) {
	c, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	extra, err := matcher.NewVocabulary("test-extra-dim", append(c.Dims(), "sql.custom"), c.Aliases())
	if err != nil {
		t.Fatalf("build extra vocabulary: %v", err)
	}
	doc := matcher.AllOf(matcher.ClauseExpr(matcher.Clause{Dim: "sql.custom", Op: "eq", Value: 3}))
	if err := matcher.ValidateExprVocab(extra, doc); err != nil {
		t.Fatalf("injected dim rejected: %v", err)
	}
	if err := matcher.ValidateExpr(doc); err == nil || !strings.Contains(err.Error(), `unknown dim "sql.custom"`) {
		t.Fatalf("floor must reject the injected dim, got %v", err)
	}
	truth, _, err := matcher.EvalExprVocab(extra, doc, matcher.DimMap{"sql.custom": 3})
	if err != nil || truth != matcher.TruthTrue {
		t.Fatalf("injected eval = %s, %v; want true", truth, err)
	}
	if _, _, err := matcher.EvalExpr(doc, matcher.DimMap{"sql.custom": 3}); err == nil {
		t.Fatal("floor eval must fail closed on the injected dim")
	}

	entry := matcher.Entry{
		ID: "custom", Family: "app", Rev: 1, Offer: "always", Start: "unattended", When: doc,
	}
	plan, err := matcher.BuildPlanVocab(extra, matcher.DimMap{"sql.custom": 3}, []matcher.Entry{entry}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].ID != "custom" {
		t.Fatalf("injected plan = %v, want [custom]", plan.Steps)
	}
	floorPlan, err := matcher.BuildPlan(matcher.DimMap{"sql.custom": 3}, []matcher.Entry{entry}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(floorPlan.Steps) != 0 || len(floorPlan.Ineligible) != 1 ||
		!strings.Contains(floorPlan.Ineligible[0].Reason, `unknown dim "sql.custom"`) {
		t.Fatalf("floor plan must fail closed: steps=%v ineligible=%v", floorPlan.Steps, floorPlan.Ineligible)
	}
}

// TestVocabularyAliasResolution pins alias behavior: the floor resolves sql and
// net; a vocabulary without the alias leaves the canonical observation
// unresolved (fail closed, P9).
func TestVocabularyAliasResolution(t *testing.T) {
	floor := matcher.DefaultVocabulary()
	if got := floor.Resolve("sql"); got != "sql.shared" {
		t.Fatalf("floor sql -> %q, want sql.shared", got)
	}
	if got := floor.Resolve("net"); got != "net.shared" {
		t.Fatalf("floor net -> %q, want net.shared", got)
	}
	doc := matcher.AllOf(matcher.ClauseExpr(matcher.Clause{Dim: "sql", Op: "eq", Value: 51.0}))
	truth, _, err := matcher.EvalExpr(doc, matcher.DimMap{"sql.shared": 51.0})
	if err != nil || truth != matcher.TruthTrue {
		t.Fatalf("floor alias eval = %s, %v; want true", truth, err)
	}

	noAlias, err := matcher.NewVocabulary("test-no-alias", floor.Dims(), nil)
	if err != nil {
		t.Fatal(err)
	}
	truth, reason, err := matcher.EvalExprVocab(noAlias, doc, matcher.DimMap{"sql.shared": 51.0})
	if err != nil {
		t.Fatal(err)
	}
	if truth != matcher.TruthUnknown || !strings.Contains(reason, "unknown dimension sql") {
		t.Fatalf("removed alias must fail closed, got %s (%q)", truth, reason)
	}

	invalid := map[string]struct {
		dims    []string
		aliases map[string]string
	}{
		"unknown source": {[]string{"a", "b"}, map[string]string{"missing": "a"}},
		"unknown target": {[]string{"a", "b"}, map[string]string{"a": "missing"}},
		"self alias":     {[]string{"a", "b"}, map[string]string{"a": "a"}},
		"alias chain":    {[]string{"a", "b", "c"}, map[string]string{"a": "b", "b": "c"}},
	}
	for name, tc := range invalid {
		if _, err := matcher.NewVocabulary("test-"+name, tc.dims, tc.aliases); err == nil {
			t.Fatalf("%s: NewVocabulary must fail closed", name)
		}
	}
}

// TestVocabularyConcurrentSwap evaluates the floor and an injected vocabulary
// from concurrent goroutines. With -race it proves the seam has no package
// global that a catalog swap could mutate under a live request.
func TestVocabularyConcurrentSwap(t *testing.T) {
	floor := matcher.DefaultVocabulary()
	extra, err := matcher.NewVocabulary("test-concurrent", append(floor.Dims(), "sql.custom"), floor.Aliases())
	if err != nil {
		t.Fatal(err)
	}
	floorDoc := matcher.AllOf(matcher.ClauseExpr(matcher.Clause{Dim: "sql.shared", Op: "eq", Value: 51.0}))
	extraDoc := matcher.AllOf(matcher.ClauseExpr(matcher.Clause{Dim: "sql.custom", Op: "eq", Value: 3.0}))
	floorState := matcher.DimMap{"sql.shared": 51.0}
	extraState := matcher.DimMap{"sql.custom": 3.0}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if i%2 == 0 {
					truth, _, err := matcher.EvalExprVocab(floor, floorDoc, floorState)
					if err != nil || truth != matcher.TruthTrue {
						t.Errorf("floor eval = %s, %v", truth, err)
						return
					}
					if _, _, err := matcher.EvalExprVocab(floor, extraDoc, extraState); err == nil {
						t.Error("floor must reject the injected dim")
						return
					}
					continue
				}
				truth, _, err := matcher.EvalExprVocab(extra, extraDoc, extraState)
				if err != nil || truth != matcher.TruthTrue {
					t.Errorf("extra eval = %s, %v", truth, err)
					return
				}
				truth, _, err = matcher.EvalExprVocab(extra, floorDoc, floorState)
				if err != nil || truth != matcher.TruthTrue {
					t.Errorf("extra floor-doc eval = %s, %v", truth, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
