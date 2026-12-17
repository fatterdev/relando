package matcher_test

// C5 M0 baseline goldens. The JSON file records the matcher's current behavior
// (plans, digests, ineligible reasons and three-valued evaluations) before the
// injectable-vocabulary seam (M1) and the control-plane catalog (M2) change
// shared code. A later stage that must move a digest records the change and
// the reason; this file is the machine-checked determinism anchor (A9).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
)

type c5BaselineFile struct {
	VocabularyVersion string           `json:"vocabularyVersion"`
	Plans             []c5BaselinePlan `json:"plans"`
	Evaluations       []c5BaselineEval `json:"evaluations"`
}

type c5BaselinePlan struct {
	Name             string          `json:"name"`
	State            matcher.DimMap  `json:"state"`
	Campaign         []string        `json:"campaign"`
	Catalog          []matcher.Entry `json:"catalog"`
	WantSteps        []string        `json:"wantSteps"`
	WantPlanDigest   string          `json:"wantPlanDigest"`
	WantNeedsConfirm bool            `json:"wantNeedsConfirm"`
	WantIneligible   []string        `json:"wantIneligible"`
}

type c5BaselineEval struct {
	Name       string               `json:"name"`
	Doc        matcher.PredicateDoc `json:"doc"`
	State      matcher.DimMap       `json:"state"`
	WantTruth  string               `json:"wantTruth"`
	WantReason string               `json:"wantReason"`
}

func loadC5Baseline(t *testing.T) (c5BaselineFile, string) {
	t.Helper()
	path := filepath.Join("testdata", "c5_baseline_plans.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read C5 baseline goldens: %v", err)
	}
	var file c5BaselineFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse C5 baseline goldens: %v", err)
	}
	if file.VocabularyVersion != matcher.VocabularyVersion {
		t.Fatalf("baseline vocabulary %s != current %s (an intentional floor bump must update the goldens and the reason)",
			file.VocabularyVersion, matcher.VocabularyVersion)
	}
	if len(file.Plans) == 0 || len(file.Evaluations) == 0 {
		t.Fatal("C5 baseline goldens are empty")
	}
	return file, path
}

func c5PlanOutcome(t *testing.T, res matcher.PlanResult) c5BaselinePlan {
	t.Helper()
	out := c5BaselinePlan{
		WantSteps:        []string{},
		WantPlanDigest:   res.PlanDigest,
		WantNeedsConfirm: res.PlanNeedsConfirm,
		WantIneligible:   []string{},
	}
	for _, step := range res.Steps {
		out.WantSteps = append(out.WantSteps, step.ID)
	}
	for _, item := range res.Ineligible {
		out.WantIneligible = append(out.WantIneligible, item.EntryID+"|"+item.Reason)
	}
	return out
}

// TestC5BaselineGoldens reproduces every recorded plan digest, step sequence and
// ineligible reason byte-for-byte. Set C5_BASELINE_UPDATE=1 only for an
// intentional behavior change, and record the reason in the commit.
func TestC5BaselineGoldens(t *testing.T) {
	file, path := loadC5Baseline(t)
	update := os.Getenv("C5_BASELINE_UPDATE") == "1"
	changed := false

	for i := range file.Plans {
		c := &file.Plans[i]
		res, err := matcher.BuildPlan(c.State, c.Catalog, c.Campaign)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got := c5PlanOutcome(t, res)
		if update {
			if !reflect.DeepEqual(got.WantSteps, c.WantSteps) ||
				got.WantPlanDigest != c.WantPlanDigest ||
				got.WantNeedsConfirm != c.WantNeedsConfirm ||
				!reflect.DeepEqual(got.WantIneligible, c.WantIneligible) {
				c.WantSteps = got.WantSteps
				c.WantPlanDigest = got.WantPlanDigest
				c.WantNeedsConfirm = got.WantNeedsConfirm
				c.WantIneligible = got.WantIneligible
				changed = true
			}
			continue
		}
		if !reflect.DeepEqual(got.WantSteps, c.WantSteps) ||
			got.WantPlanDigest != c.WantPlanDigest ||
			got.WantNeedsConfirm != c.WantNeedsConfirm ||
			!reflect.DeepEqual(got.WantIneligible, c.WantIneligible) {
			t.Errorf("%s drift:\n got steps=%v digest=%s confirm=%v ineligible=%v\nwant steps=%v digest=%s confirm=%v ineligible=%v",
				c.Name, got.WantSteps, got.WantPlanDigest, got.WantNeedsConfirm, got.WantIneligible,
				c.WantSteps, c.WantPlanDigest, c.WantNeedsConfirm, c.WantIneligible)
		}
	}

	for i := range file.Evaluations {
		e := &file.Evaluations[i]
		truth, reason, err := matcher.EvalExpr(e.Doc, e.State)
		if err != nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
		if update {
			if truth.String() != e.WantTruth || reason != e.WantReason {
				e.WantTruth = truth.String()
				e.WantReason = reason
				changed = true
			}
			continue
		}
		if truth.String() != e.WantTruth || reason != e.WantReason {
			t.Errorf("%s drift: got %s (%q), want %s (%q)", e.Name, truth, reason, e.WantTruth, e.WantReason)
		}
	}

	if update {
		if !changed {
			return
		}
		raw, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("updated %s", path)
	}
}

// TestC5BaselineFloorWrappers is the M1.4 drift guard: every old floor wrapper
// must produce exactly the vocab-variant result for the floor on every golden.
func TestC5BaselineFloorWrappers(t *testing.T) {
	file, _ := loadC5Baseline(t)
	floor := matcher.DefaultVocabulary()
	errText := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	for _, c := range file.Plans {
		base, err := matcher.BuildPlan(c.State, c.Catalog, c.Campaign)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		vocabPlan, err := matcher.BuildPlanVocab(floor, c.State, c.Catalog, c.Campaign)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if base.PlanDigest != vocabPlan.PlanDigest ||
			base.PlanNeedsConfirm != vocabPlan.PlanNeedsConfirm ||
			!reflect.DeepEqual(base.Steps, vocabPlan.Steps) ||
			!reflect.DeepEqual(base.Ineligible, vocabPlan.Ineligible) {
			t.Fatalf("%s: floor wrapper and BuildPlanVocab(floor) drift:\n base %+v\nvocab %+v", c.Name, base, vocabPlan)
		}
		for _, entry := range c.Catalog {
			for _, doc := range []matcher.PredicateDoc{entry.When, entry.Requires} {
				raw, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := errText(matcher.ValidatePredicateVocab(floor, raw)), errText(matcher.ValidatePredicate(raw)); got != want {
					t.Fatalf("%s: ValidatePredicate wrapper drift: %q vs %q", c.Name, got, want)
				}
				if got, want := errText(matcher.ValidateExprVocab(floor, doc)), errText(matcher.ValidateExpr(doc)); got != want {
					t.Fatalf("%s: ValidateExpr wrapper drift: %q vs %q", c.Name, got, want)
				}
				baseClauses, baseErr := matcher.RelevantUnknownClauses(doc, c.State)
				vocabClauses, vocabErr := matcher.RelevantUnknownClausesVocab(floor, doc, c.State)
				if errText(baseErr) != errText(vocabErr) || !reflect.DeepEqual(baseClauses, vocabClauses) {
					t.Fatalf("%s: RelevantUnknownClauses wrapper drift: %v/%v vs %v/%v",
						c.Name, baseClauses, baseErr, vocabClauses, vocabErr)
				}
			}
		}
	}
	for _, e := range file.Evaluations {
		baseTruth, baseReason, baseErr := matcher.EvalExpr(e.Doc, e.State)
		vocabTruth, vocabReason, vocabErr := matcher.EvalExprVocab(floor, e.Doc, e.State)
		if errText(baseErr) != errText(vocabErr) || baseTruth != vocabTruth || baseReason != vocabReason {
			t.Fatalf("%s: EvalExpr wrapper drift: %s/%q/%v vs %s/%q/%v",
				e.Name, baseTruth, baseReason, baseErr, vocabTruth, vocabReason, vocabErr)
		}
		baseBool, baseBoolErr := matcher.EvalPredicate(e.Doc, e.State)
		vocabBool, vocabBoolErr := matcher.EvalPredicateVocab(floor, e.Doc, e.State)
		if errText(baseBoolErr) != errText(vocabBoolErr) || baseBool != vocabBool {
			t.Fatalf("%s: EvalPredicate wrapper drift: %v/%v vs %v/%v",
				e.Name, baseBool, baseBoolErr, vocabBool, vocabBoolErr)
		}
	}
	clause := matcher.Clause{Dim: "sql.shared", Op: "eq", Value: 51.0}
	state := matcher.DimMap{"sql.shared": 51.0}
	baseTruth, baseReason, baseErr := matcher.EvalClause(clause, state)
	vocabTruth, vocabReason, vocabErr := matcher.EvalClauseVocab(floor, clause, state)
	if errText(baseErr) != errText(vocabErr) || baseTruth != vocabTruth || baseReason != vocabReason {
		t.Fatalf("EvalClause wrapper drift: %s/%q/%v vs %s/%q/%v",
			baseTruth, baseReason, baseErr, vocabTruth, vocabReason, vocabErr)
	}
}
