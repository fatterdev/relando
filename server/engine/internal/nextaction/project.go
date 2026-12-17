package nextaction

import (
	"sort"
	"strings"
	"time"
)

const (
	// maxPriority is the upper bound of Projection.Priority (spec §5.2).
	maxPriority = 100
	// stuckBonus is added once when any stuck flag is true.
	stuckBonus = 10
)

// codeSpec is the binding §5.2 row for one code: ordinal breaks priority ties
// (lower wins), priority is the base before the stuck bonus.
type codeSpec struct {
	code     Code
	ordinal  int
	priority int
}

// codeSpecs is the closed §5.2 table in ordinal order.
var codeSpecs = [...]codeSpec{
	{code: CodeReviewFailure, ordinal: 1, priority: 90},
	{code: CodeInvestigateStale, ordinal: 2, priority: 80},
	{code: CodeConfirmPlan, ordinal: 3, priority: 70},
	{code: CodeCollectInputs, ordinal: 4, priority: 60},
	{code: CodeFixEligibility, ordinal: 5, priority: 50},
	{code: CodeReviewPolicy, ordinal: 6, priority: 40},
	{code: CodeWaitAgent, ordinal: 7, priority: 20},
	{code: CodeNone, ordinal: 8, priority: 0},
}

func specFor(code Code) (codeSpec, bool) {
	for _, spec := range codeSpecs {
		if spec.code == code {
			return spec, true
		}
	}
	return codeSpec{}, false
}

func mustSpec(code Code) codeSpec {
	spec, ok := specFor(code)
	if !ok {
		panic("nextaction: missing code spec for " + string(code))
	}
	return spec
}

var (
	specReviewFailure    = mustSpec(CodeReviewFailure)
	specInvestigateStale = mustSpec(CodeInvestigateStale)
	specConfirmPlan      = mustSpec(CodeConfirmPlan)
	specCollectInputs    = mustSpec(CodeCollectInputs)
	specFixEligibility   = mustSpec(CodeFixEligibility)
	specReviewPolicy     = mustSpec(CodeReviewPolicy)
	specWaitAgent        = mustSpec(CodeWaitAgent)
	specNone             = mustSpec(CodeNone)
)

// attentionOrder is the binding §5.3 order. attentionSet lists in this order,
// so the output is sorted and de-duplicated by construction.
var attentionOrder = [...]AttentionReason{
	ReasonStale,
	ReasonJobStuck,
	ReasonProgressStuck,
	ReasonActionStuck,
	ReasonFailed,
	ReasonIneligible,
	ReasonCollecting,
	ReasonPolicy,
	ReasonOpenAction,
	ReasonUnknown,
}

// attentionSet collects attention reasons and emits them in spec order.
type attentionSet struct {
	present [len(attentionOrder)]bool
}

func (a *attentionSet) add(reason AttentionReason) {
	for i, candidate := range attentionOrder {
		if candidate == reason {
			a.present[i] = true
			return
		}
	}
}

func (a *attentionSet) list() []AttentionReason {
	out := make([]AttentionReason, 0, len(attentionOrder))
	for i, reason := range attentionOrder {
		if a.present[i] {
			out = append(out, reason)
		}
	}
	return out
}

// Fact names used in the human reason when a decision fact is unknown.
const (
	factState                       = "state"
	factPlan                        = "plan"
	factCollection                  = "collection"
	factEligibility                 = "eligibility"
	factPolicy                      = "policy"
	factLiveness                    = "liveness"
	factStale                       = "stale"
	factJobStuck                    = "jobStuck"
	factProgressStuck               = "progressStuck"
	factActionStuck                 = "actionStuck"
	factLatestJobFailed             = "latestJobFailed"
	factActiveJob                   = "activeJob"
	factConfirmedPlanWaitingOnAgent = "confirmedPlanWaitingOnAgent"
	factOpenAction                  = "openAction"
)

// unknownFacts tracks the distinct decision facts that were missing or held an
// unrecognized value. The names are sorted before they are rendered, so the
// reason is deterministic.
type unknownFacts struct {
	names []string
	seen  map[string]struct{}
}

func (u *unknownFacts) add(name string) {
	if u.seen == nil {
		u.seen = make(map[string]struct{}, 4)
	}
	if _, ok := u.seen[name]; ok {
		return
	}
	u.seen[name] = struct{}{}
	u.names = append(u.names, name)
}

func (u *unknownFacts) any() bool {
	return len(u.names) > 0
}

func (u *unknownFacts) sorted() []string {
	out := append([]string(nil), u.names...)
	sort.Strings(out)
	return out
}

// Human reasons. The Portal renders these strings but never parses them.
const (
	reasonNone                  = "no action required"
	reasonUnknownNone           = "cannot determine the next action"
	reasonReviewFailure         = "latest job failed; review the failure"
	reasonConfirmPlan           = "plan requires operator confirmation"
	reasonCollectInputs         = "collecting required host inputs"
	reasonFixEligibility        = "host is ineligible"
	reasonPolicyPrefix          = "release policy limits progress: "
	reasonStale                 = "host is stale; investigate the host"
	reasonSilent                = "agent liveness is silent; investigate the host"
	reasonNever                 = "agent has never reported; investigate the host"
	reasonStaleAndNotReporting  = "host is stale and the agent is not reporting; investigate the host"
	reasonActiveJob             = "job active; waiting for the agent"
	reasonConfirmedWaiting      = "plan confirmed; waiting for the agent"
	reasonActiveAndConfirmed    = "job active and plan confirmed; waiting for the agent"
	reasonWaitAgent             = "waiting for the agent"
	reasonUnknownFactsSeparator = "; unknown facts: "
)

// knownBool returns a known boolean fact or records it as unknown.
func knownBool(f Fact[bool], name string, unknown *unknownFacts) (value, ok bool) {
	if !f.Known {
		unknown.add(name)
		return false, false
	}
	return f.Value, true
}

// knownString returns a known string fact or records it as unknown.
func knownString(f Fact[string], name string, unknown *unknownFacts) (value string, ok bool) {
	if !f.Known {
		unknown.add(name)
		return "", false
	}
	return f.Value, true
}

// validFleetState is the closed FleetRow.state set (spec §2.2).
func validFleetState(state string) bool {
	switch state {
	case "satisfied", "partial", "missing", "ineligible", "collecting",
		"installing", "reboot-pending", "pending-confirm", "queued",
		"failed", "lease-held":
		return true
	default:
		return false
	}
}

// validCollectionState is the closed collection state set.
func validCollectionState(state string) bool {
	return state == "collecting" || state == "ready"
}

// validPolicyReason is the closed §5.2 policy reason set. Empty means no policy
// limit applies.
func validPolicyReason(reason string) bool {
	switch reason {
	case "", "canary", "fleetCap", "pacing", "backoff", "retry-exhausted":
		return true
	default:
		return false
	}
}

// validLiveness is the closed §2.7 liveness set. The value unknown is accepted
// as a fact value but is treated as unknown for the projection (fail closed).
func validLiveness(liveness string) bool {
	switch liveness {
	case "live", "polling-only", "silent", "never", "unknown":
		return true
	default:
		return false
	}
}

// policyLabel renders a policy reason as human text.
func policyLabel(reason string) string {
	switch reason {
	case "canary":
		return "canary rollout"
	case "fleetCap":
		return "fleet cap"
	case "pacing":
		return "start budget"
	case "backoff":
		return "retry backoff"
	case "retry-exhausted":
		return "retry attempts exhausted"
	default:
		return reason
	}
}

// withDetail appends optional human detail to a reason.
func withDetail(reason, detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return reason
	}
	return reason + ": " + detail
}

// investigateStaleReason names the signal that selected investigate-stale.
func investigateStaleReason(stale, liveness bool, livenessValue string) string {
	switch {
	case stale && liveness:
		return reasonStaleAndNotReporting
	case stale:
		return reasonStale
	case livenessValue == "silent":
		return reasonSilent
	case livenessValue == "never":
		return reasonNever
	default:
		return reasonStale
	}
}

// waitAgentReason names the signal that selected wait-agent.
func waitAgentReason(active, confirmedWaiting bool) string {
	switch {
	case active && confirmedWaiting:
		return reasonActiveAndConfirmed
	case active:
		return reasonActiveJob
	case confirmedWaiting:
		return reasonConfirmedWaiting
	default:
		return reasonWaitAgent
	}
}

// candidate is one selected code before priority selection.
type candidate struct {
	spec     codeSpec
	selected bool
	reason   string
}

// selectCode picks the highest priority candidate; equal priorities use the
// lower ordinal (spec A6). With no selected candidate it returns none.
func selectCode(candidates []candidate) candidate {
	best := candidate{
		spec:     specNone,
		selected: true,
		reason:   reasonNone,
	}
	for _, c := range candidates {
		if !c.selected {
			continue
		}
		if c.spec.priority > best.spec.priority ||
			(c.spec.priority == best.spec.priority && c.spec.ordinal < best.spec.ordinal) {
			best = c
		}
	}
	return best
}

// withStuckBonus adds the +10 stuck bonus once and caps at 100.
func withStuckBonus(priority int) int {
	priority += stuckBonus
	if priority > maxPriority {
		return maxPriority
	}
	return priority
}

// nextActionSince applies the spec §5.4 fallback chain and normalizes to UTC.
func nextActionSince(facts Facts) time.Time {
	if !facts.StateSince.IsZero() {
		return facts.StateSince.UTC()
	}
	if !facts.OldestJobUpdatedAt.IsZero() {
		return facts.OldestJobUpdatedAt.UTC()
	}
	if !facts.LastSeenAt.IsZero() {
		return facts.LastSeenAt.UTC()
	}
	if !facts.Now.IsZero() {
		return facts.Now.UTC()
	}
	return time.Time{}
}

// Project is the pure nextaction-v1 projection. It never reads the clock, the
// database, or the network: every input is in facts.
//
// Unknown or missing decision facts never select an optimistic code. A known
// blocking fact still selects its code; the unknown attention reason is then
// added to the projection.
func Project(facts Facts) Projection {
	var unknown unknownFacts

	state, stateKnown := knownString(facts.State, factState, &unknown)
	if stateKnown && !validFleetState(state) {
		unknown.add(factState)
		stateKnown = false
	}

	needsConfirm, needsConfirmKnown := knownBool(facts.PlanNeedsConfirm, factPlan, &unknown)
	confirmed, confirmedKnown := knownBool(facts.PlanConfirmed, factPlan, &unknown)
	planKnown := needsConfirmKnown && confirmedKnown

	collectionState, collectionKnown := knownString(facts.CollectionState, factCollection, &unknown)
	if collectionKnown && !validCollectionState(collectionState) {
		unknown.add(factCollection)
		collectionKnown = false
	}

	ineligibleBlocking, eligibilityKnown := knownBool(facts.IneligibleBlocking, factEligibility, &unknown)

	policyReason, policyKnown := knownString(facts.PolicyReason, factPolicy, &unknown)
	if policyKnown && !validPolicyReason(policyReason) {
		unknown.add(factPolicy)
		policyKnown = false
	}

	liveness, livenessKnown := knownString(facts.Liveness, factLiveness, &unknown)
	if livenessKnown && (!validLiveness(liveness) || liveness == "unknown") {
		unknown.add(factLiveness)
		livenessKnown = false
	}

	stale, staleKnown := knownBool(facts.Stale, factStale, &unknown)
	jobStuck, jobStuckKnown := knownBool(facts.JobStuck, factJobStuck, &unknown)
	progressStuck, progressStuckKnown := knownBool(facts.ProgressStuck, factProgressStuck, &unknown)
	actionStuck, actionStuckKnown := knownBool(facts.ActionStuck, factActionStuck, &unknown)

	latestJobFailed, latestJobFailedKnown := knownBool(facts.LatestJobFailed, factLatestJobFailed, &unknown)
	activeJob, activeJobKnown := knownBool(facts.ActiveJob, factActiveJob, &unknown)
	confirmedWaiting, confirmedWaitingKnown := knownBool(
		facts.ConfirmedPlanWaitingOnAgent, factConfirmedPlanWaitingOnAgent, &unknown,
	)
	openAction, openActionKnown := knownBool(facts.OpenAction, factOpenAction, &unknown)

	var attention attentionSet
	if staleKnown && stale {
		attention.add(ReasonStale)
	}
	if jobStuckKnown && jobStuck {
		attention.add(ReasonJobStuck)
	}
	if progressStuckKnown && progressStuck {
		attention.add(ReasonProgressStuck)
	}
	if actionStuckKnown && actionStuck {
		attention.add(ReasonActionStuck)
	}
	if latestJobFailedKnown && latestJobFailed {
		attention.add(ReasonFailed)
	}
	if eligibilityKnown && ineligibleBlocking {
		attention.add(ReasonIneligible)
	}
	if collectionKnown && collectionState == "collecting" {
		attention.add(ReasonCollecting)
	}
	if policyKnown && policyReason != "" {
		attention.add(ReasonPolicy)
	}
	if openActionKnown && openAction {
		attention.add(ReasonOpenAction)
	}
	if unknown.any() {
		attention.add(ReasonUnknown)
	}

	var candidates []candidate
	if latestJobFailedKnown && latestJobFailed {
		candidates = append(candidates, candidate{
			spec:     specReviewFailure,
			selected: true,
			reason:   withDetail(reasonReviewFailure, facts.StateReason),
		})
	}

	staleSignal := staleKnown && stale
	livenessSignal := livenessKnown && (liveness == "silent" || liveness == "never")
	if staleSignal || livenessSignal {
		candidates = append(candidates, candidate{
			spec:     specInvestigateStale,
			selected: true,
			reason:   investigateStaleReason(staleSignal, livenessSignal, liveness),
		})
	}

	if planKnown && needsConfirm && !confirmed {
		candidates = append(candidates, candidate{
			spec:     specConfirmPlan,
			selected: true,
			reason:   reasonConfirmPlan,
		})
	}

	if collectionKnown && collectionState == "collecting" {
		candidates = append(candidates, candidate{
			spec:     specCollectInputs,
			selected: true,
			reason:   withDetail(reasonCollectInputs, facts.StateReason),
		})
	}

	if stateKnown && state == "ineligible" && eligibilityKnown && ineligibleBlocking {
		candidates = append(candidates, candidate{
			spec:     specFixEligibility,
			selected: true,
			reason:   withDetail(reasonFixEligibility, facts.StateReason),
		})
	}

	if policyKnown && policyReason != "" {
		candidates = append(candidates, candidate{
			spec:     specReviewPolicy,
			selected: true,
			reason:   reasonPolicyPrefix + policyLabel(policyReason),
		})
	}

	activeSignal := activeJobKnown && activeJob
	confirmedSignal := confirmedWaitingKnown && confirmedWaiting
	if activeSignal || confirmedSignal {
		candidates = append(candidates, candidate{
			spec:     specWaitAgent,
			selected: true,
			reason:   waitAgentReason(activeSignal, confirmedSignal),
		})
	}

	best := selectCode(candidates)
	projection := Projection{
		Code:             best.spec.code,
		Reason:           best.reason,
		Priority:         best.spec.priority,
		AttentionReasons: attention.list(),
		NextActionSince:  nextActionSince(facts),
	}

	if projection.Code == CodeNone {
		if unknown.any() {
			projection.Reason = reasonUnknownNone + reasonUnknownFactsSeparator +
				strings.Join(unknown.sorted(), ", ")
		} else {
			projection.Reason = reasonNone
		}
	}

	if (jobStuckKnown && jobStuck) ||
		(progressStuckKnown && progressStuck) ||
		(actionStuckKnown && actionStuck) {
		projection.Priority = withStuckBonus(projection.Priority)
	}

	return projection
}
