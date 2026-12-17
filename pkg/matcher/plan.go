package matcher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// Compensation declares the recovery executor for a failed step (O6). It is a
// normal executor invocation, not a new job state; an entry without one fails
// with manual-recovery.
type Compensation struct {
	ExecutorID  string         `json:"executorId"`
	ExecutorRev int            `json:"executorRev,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
}

// Entry is a catalog row used by the planner.
type Entry struct {
	ID            string         `json:"id"`
	Family        string         `json:"family"`
	Rev           int            `json:"rev"`
	Priority      int            `json:"priority"`
	When          PredicateDoc   `json:"when,omitempty"`
	Requires      PredicateDoc   `json:"requires,omitempty"`
	Offer         string         `json:"offer,omitempty"` // always | when_required | campaign_only
	Start         string         `json:"start,omitempty"` // interactive | unattended | unattended_after_confirm
	Replaces      []string       `json:"replaces,omitempty"`
	Advances      map[string]any `json:"advances,omitempty"`
	ExecutorID    string         `json:"executorId,omitempty"`
	ExecutorRev   int            `json:"executorRev,omitempty"`
	Params        map[string]any `json:"params,omitempty"`
	ContentHash   string         `json:"contentHash,omitempty"`
	ArtifactURI   string         `json:"artifactUri,omitempty"`
	SchemaVersion int            `json:"schemaVersion,omitempty"`
	// O6 compensation contract. Both fields are omitempty so pre-O6 plans keep
	// their exact JSON shape and the plan digest (ID@rev) is unchanged.
	Compensable  bool          `json:"compensable,omitempty"`
	Compensation *Compensation `json:"compensation,omitempty"`
}

// Ineligible explains why an entry or host need was skipped.
type Ineligible struct {
	EntryID string `json:"entryId,omitempty"`
	Reason  string `json:"reason"`
}

// PlanResult is the ordered plan plus confirm flag, canonical digest, and exclusions.
type PlanResult struct {
	Steps            []Entry      `json:"steps,omitempty"`
	PlanDigest       string       `json:"planDigest,omitempty"`
	PlanNeedsConfirm bool         `json:"planNeedsConfirm"`
	Ineligible       []Ineligible `json:"ineligible,omitempty"`
}

const maxPlanIterations = 64

// PlanDigest computes the canonical SHA-256 hex digest of an ordered plan's entryId@rev sequence.
// Empty plans return "".
func PlanDigest(steps []Entry) string {
	if len(steps) == 0 {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("relando-plan-v1\n"))
	for _, s := range steps {
		_, _ = fmt.Fprintf(h, "%s@%d\n", s.ID, s.Rev)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RecordApplied appends entryID (and entryID@rev) into sim["entryApplied"] without losing prior entries.
func RecordApplied(sim DimMap, entryID string, rev int) {
	set := AppliedSet(sim)
	if entryID != "" {
		set[entryID] = struct{}{}
		set[fmt.Sprintf("%s@%d", entryID, rev)] = struct{}{}
	}
	list := make([]string, 0, len(set))
	for k := range set {
		list = append(list, k)
	}
	sort.Strings(list)
	sim["entryApplied"] = list
}

// BuildPlan simulates the matcher until stable (P13) against the floor
// vocabulary. campaignIDs lists entry IDs explicitly included by the open
// Release (pulls when_required).
func BuildPlan(state DimMap, catalog []Entry, campaignIDs []string) (PlanResult, error) {
	return BuildPlanVocab(DefaultVocabulary(), state, catalog, campaignIDs)
}

// BuildPlanVocab is BuildPlan against an explicit vocabulary.
func BuildPlanVocab(v *Vocabulary, state DimMap, catalog []Entry, campaignIDs []string) (PlanResult, error) {
	if v == nil {
		return PlanResult{}, fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	campaign := map[string]struct{}{}
	for _, id := range campaignIDs {
		campaign[id] = struct{}{}
	}

	byID := map[string]Entry{}
	for _, e := range catalog {
		byID[e.ID] = e
	}

	replaced := map[string]struct{}{}
	sim := cloneDims(state)
	// Seed replaced set from entries already applied on the host.
	for appID := range AppliedSet(sim) {
		if e, ok := byID[appID]; ok {
			for _, r := range e.Replaces {
				replaced[r] = struct{}{}
			}
		}
	}

	var steps []Entry
	var ineligible []Ineligible
	planned := map[string]struct{}{}

	for iter := 0; iter < maxPlanIterations; iter++ {
		pulled := computePulledWhenRequired(v, sim, catalog, steps, planned, replaced, campaign, byID)
		var rawCandidates []Entry

		for _, e := range catalog {
			if _, done := planned[e.ID]; done {
				continue
			}
			if _, gone := replaced[e.ID]; gone {
				continue
			}
			if isSuperseded(e.ID, steps, sim, byID) {
				continue
			}

			if err := ValidatePredicateVersion(e.SchemaVersion); err != nil {
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: err.Error()})
				continue
			}
			if err := ValidateOfferMode(e.Offer); err != nil {
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: err.Error()})
				continue
			}
			if err := ValidateStartMode(e.Start); err != nil {
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: err.Error()})
				continue
			}

			offer := e.Offer
			if offer == "" {
				offer = "always"
			}
			switch offer {
			case "when_required":
				_, isPulled := pulled[e.ID]
				_, inCamp := campaign[e.ID]
				if !isPulled && !inCamp {
					continue
				}
			case "campaign_only":
				// campaign_only enters only when explicitly included in
				// campaignEntryIds (docs/02-protocol.md §2); it is never
				// pulled by another entry's requires.
				if _, inCamp := campaign[e.ID]; !inCamp {
					continue
				}
			}

			whenTruth, whenReason, err := EvalExprVocab(v, e.When, sim)
			if err != nil {
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: err.Error()})
				continue
			}
			switch whenTruth {
			case TruthFalse:
				continue
			case TruthUnknown:
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: whenReason})
				continue
			}
			reqTruth, reqReason, err := EvalExprVocab(v, e.Requires, sim)
			if err != nil {
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: err.Error()})
				continue
			}
			switch reqTruth {
			case TruthFalse:
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: "requires not satisfied"})
				continue
			case TruthUnknown:
				ineligible = append(ineligible, Ineligible{EntryID: e.ID, Reason: "requires: " + reqReason})
				continue
			}
			rawCandidates = append(rawCandidates, e)
		}

		// Filter out candidates superseded by another currently eligible candidate in the same cycle
		// (unless both mutually replace each other, in which case priority/id breaks the tie).
		candidates := filterSameCycleReplaced(rawCandidates)
		if len(candidates) == 0 {
			break
		}

		// Collision tie-break: pick highest priority, then stable id, then latest rev.
		best := candidates[0]
		for _, c := range candidates[1:] {
			if c.Priority > best.Priority ||
				(c.Priority == best.Priority && c.ID < best.ID) ||
				(c.Priority == best.Priority && c.ID == best.ID && c.Rev > best.Rev) {
				best = c
			}
		}

		steps = append(steps, best)
		planned[best.ID] = struct{}{}
		for _, r := range best.Replaces {
			replaced[r] = struct{}{}
		}
		applyAdvances(v, sim, best)
		RecordApplied(sim, best.ID, best.Rev)
	}

	needsConfirm := false
	for _, s := range steps {
		if RequiresConfirmStart(s.Start) {
			needsConfirm = true
			break
		}
	}

	// Remove transient ineligible notes for entries that ultimately succeeded in later simulation steps
	// or were superseded by a replacement step.
	var finalIneligible []Ineligible
	for _, item := range dedupeIneligible(ineligible) {
		if item.EntryID != "" {
			if _, ok := planned[item.EntryID]; ok {
				continue
			}
			if _, ok := replaced[item.EntryID]; ok {
				continue
			}
		}
		finalIneligible = append(finalIneligible, item)
	}

	return PlanResult{
		Steps:            steps,
		PlanDigest:       PlanDigest(steps),
		PlanNeedsConfirm: needsConfirm,
		Ineligible:       finalIneligible,
	}, nil
}

func cloneDims(s DimMap) DimMap {
	out := DimMap{}
	for k, v := range s {
		out[k] = v
	}
	return out
}

func applyAdvances(v *Vocabulary, sim DimMap, e Entry) {
	for k, val := range e.Advances {
		sim[k] = val
		if can := v.Resolve(k); can != k {
			sim[can] = val
		}
	}
}

func isSuperseded(id string, steps []Entry, sim DimMap, byID map[string]Entry) bool {
	for _, s := range steps {
		for _, r := range s.Replaces {
			if r == id {
				return true
			}
		}
	}
	for appID := range AppliedSet(sim) {
		if e, ok := byID[appID]; ok {
			for _, r := range e.Replaces {
				if r == id {
					return true
				}
			}
		}
	}
	return false
}

func filterSameCycleReplaced(cands []Entry) []Entry {
	if len(cands) <= 1 {
		return cands
	}
	replacesMap := map[string]map[string]struct{}{}
	for _, c := range cands {
		m := map[string]struct{}{}
		for _, r := range c.Replaces {
			m[r] = struct{}{}
		}
		replacesMap[c.ID] = m
	}
	var out []Entry
	for _, c := range cands {
		superseded := false
		for _, other := range cands {
			if other.ID == c.ID {
				continue
			}
			_, otherReplacesC := replacesMap[other.ID][c.ID]
			_, cReplacesOther := replacesMap[c.ID][other.ID]
			if otherReplacesC && !cReplacesOther {
				superseded = true
				break
			}
		}
		if !superseded {
			out = append(out, c)
		}
	}
	return out
}

// computePulledWhenRequired computes the transitive closure of when_required entries
// needed by active demanders whose `when` holds on sim (either offer=always, in campaign,
// already in steps, or transitively pulled).
func computePulledWhenRequired(
	v *Vocabulary,
	sim DimMap,
	catalog []Entry,
	steps []Entry,
	planned map[string]struct{},
	replaced map[string]struct{},
	campaign map[string]struct{},
	byID map[string]Entry,
) map[string]struct{} {
	pulled := map[string]struct{}{}
	demanders := map[string]Entry{}

	for _, s := range steps {
		demanders[s.ID] = s
	}
	for _, e := range catalog {
		if _, done := planned[e.ID]; done {
			continue
		}
		if _, gone := replaced[e.ID]; gone {
			continue
		}
		if isSuperseded(e.ID, steps, sim, byID) {
			continue
		}
		if ValidatePredicateVersion(e.SchemaVersion) != nil {
			continue
		}
		offer := e.Offer
		if offer == "" {
			offer = "always"
		}
		_, inCamp := campaign[e.ID]
		if offer != "always" && !inCamp {
			continue
		}
		if truth, _, err := EvalExprVocab(v, e.When, sim); err == nil && truth == TruthTrue {
			demanders[e.ID] = e
		}
	}

	for hop := 0; hop < len(catalog)+1; hop++ {
		changed := false
		for _, d := range demanders {
			reqTruth, _, err := EvalExprVocab(v, d.Requires, sim)
			if err != nil || reqTruth == TruthTrue {
				continue
			}
			// Only positive clauses drive pulls. A clause under `not` must not
			// cause an entry to be pulled to make the negated condition false.
			var clauses []Clause
			WalkClauses(d.Requires, true, func(cl Clause, positive bool) {
				if positive {
					clauses = append(clauses, cl)
					return
				}
				// not (entryApplied neq X) is equivalent to entryApplied eq X:
				// a positive dependency that may be pulled.
				if cl.Dim == "entryApplied" && cl.Op == "neq" {
					clauses = append(clauses, Clause{Dim: "entryApplied", Op: "eq", Value: cl.Value})
				}
			})
			for _, cl := range clauses {
				if truth, _, err := evalClauseTruth(v, cl, sim); err == nil && truth == TruthTrue {
					continue
				}
				for _, cand := range catalog {
					if _, done := planned[cand.ID]; done {
						continue
					}
					if _, gone := replaced[cand.ID]; gone {
						continue
					}
					if cand.Offer != "when_required" {
						continue
					}
					if _, already := pulled[cand.ID]; already {
						continue
					}
					if ValidatePredicateVersion(cand.SchemaVersion) != nil {
						continue
					}
					if truth, _, err := EvalExprVocab(v, cand.When, sim); err != nil || truth != TruthTrue {
						continue
					}
					if entrySatisfiesOrAdvancesClause(v, cand, cl, sim) {
						pulled[cand.ID] = struct{}{}
						demanders[cand.ID] = cand
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	return pulled
}

func entrySatisfiesOrAdvancesClause(v *Vocabulary, cand Entry, cl Clause, sim DimMap) bool {
	if cl.Dim == "entryApplied" {
		switch cl.Op {
		case "eq":
			return fmt.Sprint(cl.Value) == cand.ID
		case "in":
			items, err := sliceItems(cl.Value)
			if err != nil {
				return false
			}
			for _, it := range items {
				if fmt.Sprint(it) == cand.ID {
					return true
				}
			}
		}
		return false
	}
	targetCan := resolveDim(v, cl.Dim)
	for advKey, advVal := range cand.Advances {
		if resolveDim(v, advKey) == targetCan {
			cur, ok := lookup(v, sim, targetCan)
			if !ok || !compareEqual(cur, advVal) {
				return true
			}
		}
	}
	return false
}

func dedupeIneligible(in []Ineligible) []Ineligible {
	seen := map[string]struct{}{}
	var out []Ineligible
	for _, i := range in {
		key := i.EntryID + "|" + i.Reason
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, i)
	}
	return out
}
