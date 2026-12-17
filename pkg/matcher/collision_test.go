package matcher_test

import (
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
)

func TestDetectPublishCollisionsSameWhen(t *testing.T) {
	when := all(cl("sql.shared", "eq", 51))
	existing := []matcher.Entry{{
		ID: "a", Family: "sql", Priority: 10, When: when,
	}}
	cand := matcher.Entry{
		ID: "b", Family: "sql", Priority: 10, When: when,
	}
	cols := matcher.DetectPublishCollisions(cand, existing)
	if len(cols) != 1 {
		t.Fatalf("want 1 collision, got %#v", cols)
	}
}

func TestDetectPublishCollisionsDifferentPriorityOK(t *testing.T) {
	when := all(cl("sql.shared", "eq", 51))
	existing := []matcher.Entry{{
		ID: "a", Family: "sql", Priority: 20, When: when,
	}}
	cand := matcher.Entry{
		ID: "b", Family: "sql", Priority: 10, When: when,
	}
	if cols := matcher.DetectPublishCollisions(cand, existing); len(cols) != 0 {
		t.Fatalf("priority differs: %#v", cols)
	}
}

func TestDetectPublishCollisionsMissingRequires(t *testing.T) {
	cand := matcher.Entry{
		ID: "b", Family: "sql", Priority: 10,
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: all(cl("entryApplied", "eq", "missing_pkg")),
	}
	cols := matcher.DetectPublishCollisions(cand, nil)
	if len(cols) != 1 || cols[0].OtherID != "missing_pkg" {
		t.Fatalf("got %#v", cols)
	}
}

func TestDetectPublishCollisionsRequiresIn(t *testing.T) {
	known := []matcher.Entry{{ID: "a", Family: "sql"}, {ID: "b", Family: "sql"}}
	cand := matcher.Entry{
		ID: "c", Family: "sql", Priority: 10,
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: all(cl("entryApplied", "in", []any{"a", "b"})),
	}
	if cols := matcher.DetectPublishCollisions(cand, known); len(cols) != 0 {
		t.Fatalf("in with known ids must not collide: %#v", cols)
	}
	cand.Requires = all(cl("entryApplied", "in", []any{"a", "missing_pkg"}))
	cols := matcher.DetectPublishCollisions(cand, known)
	if len(cols) != 1 || cols[0].OtherID != "missing_pkg" {
		t.Fatalf("in with an unknown id must collide once: %#v", cols)
	}
}

func TestDetectPublishCollisionsNegativeEntryApplied(t *testing.T) {
	base := matcher.Entry{
		ID: "c", Family: "sql", Priority: 10,
		When: all(cl("sql.shared", "eq", 51)),
	}

	cand := base
	cand.Requires = not(cl("entryApplied", "eq", "missing_pkg"))
	if cols := matcher.DetectPublishCollisions(cand, nil); len(cols) != 0 {
		t.Fatalf("not entryApplied eq unknown must not block: %#v", cols)
	}

	cand.Requires = not(cl("entryApplied", "in", []any{"missing_pkg"}))
	if cols := matcher.DetectPublishCollisions(cand, nil); len(cols) != 0 {
		t.Fatalf("not entryApplied in unknown must not block: %#v", cols)
	}

	cand.Requires = not(cl("entryApplied", "neq", "missing_pkg"))
	cols := matcher.DetectPublishCollisions(cand, nil)
	if len(cols) != 1 || cols[0].OtherID != "missing_pkg" {
		t.Fatalf("not entryApplied neq unknown must block once: %#v", cols)
	}
}

func TestDetectPublishCollisionsRequiresNeqNotADependency(t *testing.T) {
	cand := matcher.Entry{
		ID: "c", Family: "sql", Priority: 10,
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: all(cl("entryApplied", "neq", "other")),
	}
	if cols := matcher.DetectPublishCollisions(cand, nil); len(cols) != 0 {
		t.Fatalf("neq is not a satisfied-by dependency: %#v", cols)
	}
}
