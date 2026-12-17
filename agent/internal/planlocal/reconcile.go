package planlocal

import (
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/pkg/matcher"
)

type Result struct {
	Local          matcher.PlanResult
	Engine         engineclient.DueBundle
	Preferred      matcher.PlanResult
	Mismatch       bool
	MismatchDetail string
}

// latestCatalog collapses multi-revision active entries to the highest rev per ID,
// matching Engine LatestActiveCatalog semantics.
func latestCatalog(catalog []matcher.Entry) []matcher.Entry {
	idxByID := map[string]int{}
	for i, e := range catalog {
		if prev, ok := idxByID[e.ID]; !ok || e.Rev >= catalog[prev].Rev {
			idxByID[e.ID] = i
		}
	}
	ids := make([]string, 0, len(idxByID))
	for id := range idxByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]matcher.Entry, 0, len(ids))
	for _, id := range ids {
		out = append(out, catalog[idxByID[id]])
	}
	return out
}

func mergeCampaign(localOverride, engineCampaign []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, src := range [][]string{engineCampaign, localOverride} {
		for _, id := range src {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func BuildAndReconcile(state matcher.DimMap, catalog []matcher.Entry, campaign []string, due engineclient.DueBundle) Result {
	return BuildAndReconcileVocab(matcher.DefaultVocabulary(), state, catalog, campaign, due)
}

// BuildAndReconcileVocab is BuildAndReconcile against an explicit vocabulary
// (floor ∪ verified supplements, C5b/M7). A nil vocabulary keeps the floor.
func BuildAndReconcileVocab(vocab *matcher.Vocabulary, state matcher.DimMap, catalog []matcher.Entry, campaign []string, due engineclient.DueBundle) Result {
	if vocab == nil {
		vocab = matcher.DefaultVocabulary()
	}
	effectiveCampaign := mergeCampaign(campaign, due.CampaignEntryIDs)
	local, err := matcher.BuildPlanVocab(vocab, state, latestCatalog(catalog), effectiveCampaign)
	if err != nil {
		local = matcher.PlanResult{Ineligible: []matcher.Ineligible{{Reason: err.Error()}}}
	} else {
		// The Engine's supply resolver removes blocked steps after BuildPlan.
		// Mirror that here so a stale/error/no-provider step does not create a
		// false P13 mismatch while unrelated steps still run.
		blocked := map[string]struct{}{}
		for _, inel := range due.Ineligible {
			if inel.EntryID != "" {
				blocked[inel.EntryID] = struct{}{}
			}
		}
		// D11: collecting entries are blocked by read-only collection
		// requirements and no longer appear in ineligible. Mirror the Engine
		// so P13 parity holds and a collecting step never executes.
		if due.Collection != nil {
			for _, entry := range due.Collection.Entries {
				if entry.EntryID != "" {
					blocked[entry.EntryID] = struct{}{}
				}
			}
		}
		filtered := make([]matcher.Entry, 0, len(local.Steps))
		for _, step := range local.Steps {
			if _, skip := blocked[step.ID]; skip {
				continue
			}
			filtered = append(filtered, step)
		}
		local.Steps = filtered
		local.PlanDigest = matcher.PlanDigest(filtered)
		local.PlanNeedsConfirm = false
		for _, step := range filtered {
			if matcher.RequiresConfirmStart(step.Start) {
				local.PlanNeedsConfirm = true
				break
			}
		}
	}
	r := Result{Local: local, Engine: due, Preferred: local}
	localIDs := stepIDs(local.Steps)
	engineIDs := stepIDs(due.Plan)
	digestMismatch := due.PlanDigest != "" && local.PlanDigest != due.PlanDigest
	if !sameIDs(localIDs, engineIDs) || local.PlanNeedsConfirm != due.PlanNeedsConfirm || digestMismatch {
		r.Mismatch = true
		r.MismatchDetail = fmt.Sprintf(
			"local=%v digest=%s confirm=%v; engine=%v digest=%s confirm=%v",
			localIDs, local.PlanDigest, local.PlanNeedsConfirm,
			engineIDs, due.PlanDigest, due.PlanNeedsConfirm,
		)
		log.Printf("plan reconcile: mismatch with /due: %s", r.MismatchDetail)
	}
	return r
}

func stepIDs(steps []matcher.Entry) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.ID)
	}
	return out
}

func sameIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func Summarize(r Result) string {
	return fmt.Sprintf("steps=[%s] digest=%s needsConfirm=%v mismatch=%v",
		strings.Join(stepIDs(r.Preferred.Steps), ","), r.Preferred.PlanDigest, r.Preferred.PlanNeedsConfirm, r.Mismatch)
}
