package matcher_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
)

func TestValidateFailClosedUnknownDim(t *testing.T) {
	raw := json.RawMessage(`{"all":[{"dim":"unknown.dim","op":"eq","value":1}]}`)
	if err := matcher.ValidatePredicate(raw); err == nil {
		t.Fatal("expected fail-closed on unknown dim")
	}
}

func TestValidateFailClosedUnknownKey(t *testing.T) {
	raw := json.RawMessage(`{"all":[],"foo":1}`)
	if err := matcher.ValidatePredicate(raw); err == nil {
		t.Fatal("expected fail-closed on unknown key")
	}
}

func TestValidateNotNode(t *testing.T) {
	valid := json.RawMessage(`{"not":{"all":[{"dim":"sql.shared","op":"eq","value":51}]}}`)
	if err := matcher.ValidatePredicate(valid); err != nil {
		t.Fatalf("not node must be valid in v2: %v", err)
	}
	for name, raw := range map[string]json.RawMessage{
		"not with list":    json.RawMessage(`{"not":[{"dim":"sql.shared","op":"eq","value":51}]}`),
		"not as op":        json.RawMessage(`{"all":[{"dim":"sql.shared","op":"not","value":51}]}`),
		"not with sibling": json.RawMessage(`{"not":{"dim":"sql.shared","op":"eq","value":51},"all":[]}`),
		"null not":         json.RawMessage(`{"not":null}`),
	} {
		if err := matcher.ValidatePredicate(raw); err == nil {
			t.Fatalf("%s: expected fail-closed", name)
		}
	}
}

func TestGoldenSQLStep(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51.0}
	catalog := []matcher.Entry{{
		ID: "sql_52", Rev: 1, Family: "sql", Priority: 10, Offer: "always", Start: "unattended",
		When:     all(cl("sql.shared", "eq", 51.0)),
		Advances: map[string]any{"sql.shared": 52.0},
	}}
	res, err := matcher.BuildPlan(state, catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 1 || res.Steps[0].ID != "sql_52" {
		t.Fatalf("plan=%v", stepIDs(res))
	}
	if res.PlanNeedsConfirm {
		t.Fatal("expected no confirm")
	}
	if res.PlanDigest == "" {
		t.Fatal("expected non-empty PlanDigest")
	}
}

func TestGoldenNetJumpRequiresPlatform(t *testing.T) {
	state := matcher.DimMap{"net.shared": 7.0, "dotnetAspNetHost": 8.0}
	net8 := matcher.Entry{
		ID: "net_8", Family: "net", Priority: 20, Offer: "always", Start: "interactive",
		When:     all(cl("net.shared", "lt", 8.0)),
		Requires: all(cl("dotnetAspNetHost", "gte", 10.0)),
		Advances: map[string]any{"net.shared": 8.0},
	}
	res, err := matcher.BuildPlan(state, []matcher.Entry{net8}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 0 {
		t.Fatalf("expected empty plan, got %v", stepIDs(res))
	}
	if len(res.Ineligible) == 0 {
		t.Fatal("expected ineligible for requires")
	}

	state["dotnetAspNetHost"] = 10.0
	res, err = matcher.BuildPlan(state, []matcher.Entry{net8}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 1 || res.Steps[0].ID != "net_8" || !res.PlanNeedsConfirm {
		t.Fatalf("got steps=%v confirm=%v", stepIDs(res), res.PlanNeedsConfirm)
	}
}

func TestGoldenWhenRequiredViaCampaign(t *testing.T) {
	state := matcher.DimMap{"windowsVersion": "10.0.19041", "dotnetAspNetHost": 8.0}
	platform := matcher.Entry{
		ID: "dotnet10", Family: "platform", Priority: 5, Offer: "when_required", Start: "unattended",
		When:     all(cl("windowsVersion", "gte", "10.0.19041")),
		Advances: map[string]any{"dotnetAspNetHost": 10.0},
	}
	res, err := matcher.BuildPlan(state, []matcher.Entry{platform}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 0 {
		t.Fatalf("when_required must not self-offer, got %v", stepIDs(res))
	}

	res, err = matcher.BuildPlan(state, []matcher.Entry{platform}, []string{"dotnet10"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 1 || res.Steps[0].ID != "dotnet10" {
		t.Fatalf("campaign pull failed: %v", stepIDs(res))
	}
}

func TestTransitivePulledByRequiresLookahead(t *testing.T) {
	state := matcher.DimMap{"windowsVersion": "10.0.19045", "dotnetAspNetHost": 8.0, "net.shared": 7.0}
	prereq := matcher.Entry{
		ID: "vc_redist", Family: "platform", Rev: 1, Offer: "when_required", Start: "unattended",
		When: all(cl("windowsVersion", "gte", "10.0.19041")),
	}
	dotnet10 := matcher.Entry{
		ID: "dotnet10", Family: "platform", Rev: 1, Offer: "when_required", Start: "unattended",
		When:     all(cl("windowsVersion", "gte", "10.0.19041")),
		Requires: all(cl("entryApplied", "eq", "vc_redist")),
		Advances: map[string]any{"dotnetAspNetHost": 10.0},
	}
	net8 := matcher.Entry{
		ID: "net_8", Family: "net", Rev: 1, Offer: "always", Start: "unattended_after_confirm",
		When:     all(cl("net.shared", "lt", 8.0)),
		Requires: all(cl("dotnetAspNetHost", "gte", 10.0)),
		Advances: map[string]any{"net.shared": 8.0},
	}

	res, err := matcher.BuildPlan(state, []matcher.Entry{net8, dotnet10, prereq}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"vc_redist", "dotnet10", "net_8"}
	got := stepIDs(res)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("transitive pull got=%v want=%v", got, want)
	}
	if !res.PlanNeedsConfirm {
		t.Fatal("unattended_after_confirm must set PlanNeedsConfirm=true")
	}
	if len(res.Ineligible) != 0 {
		t.Fatalf("expected transient ineligible cleared once planned, got %v", res.Ineligible)
	}
}

func TestReplacesSupersedesSameCycleAndApplied(t *testing.T) {
	cu25 := matcher.Entry{
		ID: "cu25", Family: "platform", Rev: 1, Priority: 100, Offer: "always", Start: "unattended",
		When:     all(cl("entryApplied", "neq", "cu25")),
		Advances: map[string]any{"dbEngineVersion": "16.0.4125"},
	}
	cu26 := matcher.Entry{
		ID: "cu26", Family: "platform", Rev: 1, Priority: 10, Offer: "always", Start: "unattended",
		Replaces: []string{"cu25"},
		When:     all(cl("entryApplied", "neq", "cu26")),
		Advances: map[string]any{"dbEngineVersion": "16.0.4135"},
	}

	// Same cycle: cu26 replaces cu25 even though cu25 had higher priority.
	res, err := matcher.BuildPlan(matcher.DimMap{}, []matcher.Entry{cu25, cu26}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(res); len(got) != 1 || got[0] != "cu26" {
		t.Fatalf("same-cycle replaces failed: got=%v want=[cu26]", got)
	}

	// Already applied: if cu26 is in entryApplied, neither cu25 nor cu26 runs.
	res2, err := matcher.BuildPlan(matcher.DimMap{"entryApplied": []string{"cu26"}}, []matcher.Entry{cu25, cu26}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Steps) != 0 {
		t.Fatalf("applied replaces failed: got=%v want=[]", stepIDs(res2))
	}
}

// Positive `any` keeps the v1 planner behavior: candidates are considered for
// each unsatisfied positive clause, but once one branch is satisfied by a
// planned step the group stops pulling further candidates. This is pinned to
// avoid an unrelated change.
func TestPositiveAnyPullsAllUnsatisfiedDependencies(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51.0}
	a := matcher.Entry{
		ID: "a", Family: "app", Rev: 1, Offer: "when_required", Start: "unattended",
		When: all(cl("sql.shared", "eq", 51)),
	}
	b := matcher.Entry{
		ID: "b", Family: "app", Rev: 1, Offer: "when_required", Start: "unattended",
		When: all(cl("sql.shared", "eq", 51)),
	}
	demander := matcher.Entry{
		ID: "needs_any", Family: "app", Rev: 1, Offer: "always", Start: "unattended",
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: anyOf(cl("entryApplied", "eq", "a"), cl("entryApplied", "eq", "b")),
	}
	res, err := matcher.BuildPlan(state, []matcher.Entry{a, b, demander}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "needs_any"}
	got := stepIDs(res)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("positive any pull got=%v want=%v", got, want)
	}
}

func TestNegativeEntryAppliedDoesNotPull(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51.0}
	dep := matcher.Entry{
		ID: "dep", Family: "platform", Rev: 1, Offer: "when_required", Start: "unattended",
		When: all(cl("sql.shared", "eq", 51)),
	}
	demander := matcher.Entry{
		ID: "needs_absence", Family: "app", Rev: 1, Offer: "always", Start: "unattended",
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: not(cl("entryApplied", "eq", "dep")),
	}
	res, err := matcher.BuildPlan(state, []matcher.Entry{dep, demander}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(res); len(got) != 1 || got[0] != "needs_absence" {
		t.Fatalf("negative entryApplied must not pull dep: got=%v", got)
	}
}

func TestNegativeEntryAppliedNeqPulls(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51.0}
	dep := matcher.Entry{
		ID: "dep", Family: "platform", Rev: 1, Offer: "when_required", Start: "unattended",
		When: all(cl("sql.shared", "eq", 51)),
	}
	demander := matcher.Entry{
		ID: "needs_dep", Family: "app", Rev: 1, Offer: "always", Start: "unattended",
		When:     all(cl("sql.shared", "eq", 51)),
		Requires: not(cl("entryApplied", "neq", "dep")),
	}
	res, err := matcher.BuildPlan(state, []matcher.Entry{dep, demander}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dep", "needs_dep"}
	got := stepIDs(res)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("not entryApplied neq must pull dep: got=%v want=%v", got, want)
	}
}

func TestFailClosedUnknownStartMode(t *testing.T) {
	bad := matcher.Entry{
		ID: "bad_start", Family: "sql", Offer: "always", Start: "mystery_mode",
		When: all(cl("sql.shared", "eq", 1.0)),
	}
	res, err := matcher.BuildPlan(matcher.DimMap{"sql.shared": 1.0}, []matcher.Entry{bad}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 0 || len(res.Ineligible) != 1 {
		t.Fatalf("expected fail-closed ineligible, got steps=%v inelig=%v", stepIDs(res), res.Ineligible)
	}
}

func TestGoldenAliasSQL(t *testing.T) {
	state := matcher.DimMap{"sql": 51.0}
	catalog := []matcher.Entry{{
		ID: "sql_52", Priority: 1, Offer: "always", Start: "unattended",
		When:     all(cl("sql", "eq", 51.0)),
		Advances: map[string]any{"sql.shared": 52.0},
	}}
	res, err := matcher.BuildPlan(state, catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 1 {
		t.Fatalf("alias sql failed: %v", stepIDs(res))
	}
}

func TestGoldenCampaignOnlyViaCampaign(t *testing.T) {
	state := matcher.DimMap{"addon": 1.0, "windowsVersion": "10.0.19041", "dotnetAspNetHost": 8.0}
	addonW := matcher.Entry{
		ID: "addon_w", Family: "addon", Rev: 1, Priority: 10, Offer: "campaign_only", Start: "unattended",
		When:     all(cl("addon", "lt", 2.0)),
		Requires: all(cl("dotnetAspNetHost", "gte", 10.0)),
		Advances: map[string]any{"addon": 2.0},
	}
	platform := matcher.Entry{
		ID: "dotnet10", Family: "platform", Rev: 1, Priority: 5, Offer: "when_required", Start: "unattended",
		When:     all(cl("windowsVersion", "gte", "10.0.19041")),
		Advances: map[string]any{"dotnetAspNetHost": 10.0},
	}
	catalog := []matcher.Entry{addonW, platform}

	// Outside the campaign: campaign_only never self-offers and is not pulled
	// by other entries' requires (docs/02-protocol.md §2).
	res, err := matcher.BuildPlan(state, catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(res); len(got) != 0 {
		t.Fatalf("campaign_only must not run outside the campaign, got %v", got)
	}

	// Inside the campaign: planned, and its unmet requires pull the
	// when_required platform transitively (P13 fixed point).
	res, err = matcher.BuildPlan(state, catalog, []string{"addon_w"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dotnet10", "addon_w"}
	got := stepIDs(res)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("campaign pull got=%v want=%v", got, want)
	}
	if got := res.PlanDigest; got == "" {
		t.Fatal("expected non-empty PlanDigest")
	}
}

func TestGoldenFixtureFile(t *testing.T) {
	path := filepath.Join("testdata", "sql_step.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skip("fixture optional:", err)
	}
	var fix struct {
		State    matcher.DimMap  `json:"state"`
		Campaign []string        `json:"campaign"`
		Catalog  []matcher.Entry `json:"catalog"`
		WantIDs  []string        `json:"wantIds"`
	}
	if err := json.Unmarshal(b, &fix); err != nil {
		t.Fatal(err)
	}
	res, err := matcher.BuildPlan(fix.State, fix.Catalog, fix.Campaign)
	if err != nil {
		t.Fatal(err)
	}
	got := stepIDs(res)
	if len(got) != len(fix.WantIDs) {
		t.Fatalf("got %v want %v", got, fix.WantIDs)
	}
	for i := range got {
		if got[i] != fix.WantIDs[i] {
			t.Fatalf("got %v want %v", got, fix.WantIDs)
		}
	}
}

func stepIDs(r matcher.PlanResult) []string {
	ids := make([]string, len(r.Steps))
	for i, s := range r.Steps {
		ids[i] = s.ID
	}
	return ids
}
