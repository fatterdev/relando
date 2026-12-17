package planlocal_test

import (
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/planlocal"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
)

func TestPreferLocalOnMismatch(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51}
	catalog := []matcher.Entry{{
		ID: "sql_52", Rev: 1, Family: "sql", Priority: 10, Offer: "always", Start: "unattended",
		When: matcher.AllOf(matcher.ClauseExpr(matcher.Clause{
			Dim: "sql.shared", Op: "eq", Value: 51,
		})),
		Advances: map[string]any{"sql.shared": 52},
	}}
	due := engineclient.DueBundle{Plan: []matcher.Entry{{ID: "other"}}}
	r := planlocal.BuildAndReconcile(state, catalog, nil, due)
	if !r.Mismatch {
		t.Fatal("expected mismatch")
	}
	if len(r.Preferred.Steps) != 1 || r.Preferred.Steps[0].ID != "sql_52" {
		t.Fatalf("preferred=%#v", r.Preferred)
	}
}

func TestDueIneligibleFiltersLocalPlan(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51}
	catalog := []matcher.Entry{{
		ID: "sql_52", Rev: 1, Family: "sql", Priority: 10, Offer: "always", Start: "unattended",
		When: matcher.AllOf(matcher.ClauseExpr(matcher.Clause{
			Dim: "sql.shared", Op: "eq", Value: 51,
		})),
		Advances: map[string]any{"sql.shared": 52},
	}}
	due := engineclient.DueBundle{
		Plan:       []matcher.Entry{},
		Ineligible: []matcher.Ineligible{{EntryID: "sql_52", Reason: "db.engine.version: probe-required"}},
	}
	r := planlocal.BuildAndReconcile(state, catalog, nil, due)
	if r.Mismatch {
		t.Fatalf("supply-filtered step must not create a parity mismatch: %s", r.MismatchDetail)
	}
	if len(r.Local.Steps) != 0 {
		t.Fatalf("local steps = %+v, want none", r.Local.Steps)
	}
}

// D11: a collecting entry is absent from due.Plan and due.Ineligible. The
// Agent must still remove it from the local plan or P13 parity fails and the
// tick blocks every unrelated step.
func TestDueCollectionFiltersLocalPlan(t *testing.T) {
	state := matcher.DimMap{"sql.shared": 51}
	catalog := []matcher.Entry{{
		ID: "sql_52", Rev: 1, Family: "sql", Priority: 10, Offer: "always", Start: "unattended",
		When: matcher.AllOf(matcher.ClauseExpr(matcher.Clause{
			Dim: "sql.shared", Op: "eq", Value: 51,
		})),
		Advances: map[string]any{"sql.shared": 52},
	}}
	due := engineclient.DueBundle{
		Plan:       []matcher.Entry{},
		Ineligible: []matcher.Ineligible{},
		Collection: &supply.CollectionState{
			State:  supply.CollectionCollecting,
			Digest: "sha256:collection",
			Requirements: []supply.CollectionRequirement{{
				ID: "db.engine.version", ParameterID: "db.engine.version",
				ProviderRef: "ext.demo.probe@1", Reason: supply.CollectionReasonMissing, Blocks: []string{"sql_52"},
			}},
			Entries: []supply.CollectionEntry{{
				EntryID: "sql_52", Status: supply.CollectionCollecting, Requirements: []string{"db.engine.version"},
			}},
		},
	}
	r := planlocal.BuildAndReconcile(state, catalog, nil, due)
	if r.Mismatch {
		t.Fatalf("collecting step must not create a parity mismatch: %s", r.MismatchDetail)
	}
	if len(r.Local.Steps) != 0 {
		t.Fatalf("local steps = %+v, want none", r.Local.Steps)
	}
	if r.Local.PlanDigest != "" {
		t.Fatalf("local digest = %q, want empty", r.Local.PlanDigest)
	}
}

func TestCampaignOnlyReconcilesUsingDueCampaignEntryIDs(t *testing.T) {
	state := matcher.DimMap{"app.ver": 1}
	entry := matcher.Entry{
		ID: "app_v2", Rev: 3, Family: "app", Priority: 10, Offer: "campaign_only", Start: "unattended",
		When: matcher.AllOf(matcher.ClauseExpr(matcher.Clause{
			Dim: "app.ver", Op: "eq", Value: 1,
		})),
		Advances: map[string]any{"app.ver": 2},
	}
	catalog := []matcher.Entry{
		{ID: "app_v2", Rev: 1, Family: "app", Priority: 10, Offer: "campaign_only", Start: "unattended"},
		entry,
	}
	serverPlan, err := matcher.BuildPlan(state, []matcher.Entry{entry}, []string{"app_v2"})
	if err != nil {
		t.Fatal(err)
	}
	due := engineclient.DueBundle{
		Plan:             serverPlan.Steps,
		PlanDigest:       serverPlan.PlanDigest,
		PlanNeedsConfirm: serverPlan.PlanNeedsConfirm,
		CampaignEntryIDs: []string{"app_v2"},
	}
	r := planlocal.BuildAndReconcile(state, catalog, nil, due)
	if r.Mismatch {
		t.Fatalf("expected zero mismatch when due.CampaignEntryIDs is supplied, got detail=%q", r.MismatchDetail)
	}
	if r.Local.PlanDigest != serverPlan.PlanDigest {
		t.Fatalf("digest mismatch: local=%s server=%s", r.Local.PlanDigest, serverPlan.PlanDigest)
	}
}
