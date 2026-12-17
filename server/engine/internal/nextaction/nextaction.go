// Package nextaction is the pure, deterministic next-action projection for the
// Relando fleet operations contract (nextaction-v1).
//
// Project maps explicit per-host facts to the operator's next action, its
// priority, the attention signals, and the time the action has been pending.
// The package has no database, HTTP, or clock dependency: the caller supplies
// every fact, including the current time. A zero-value Fact is unknown, so a
// partially populated Facts never selects an optimistic action: it selects a
// known blocking code (and still reports unknown) or fails closed to none plus
// the unknown attention reason.
package nextaction

import "time"

// Version is the next-action projection version (spec §5).
const Version = "nextaction-v1"

// Code is one nextaction-v1 action code. The set is closed; the constants are
// the only values Project returns.
type Code string

// nextaction-v1 codes in priority/ordinal order (spec §5.2).
const (
	CodeReviewFailure    Code = "review-failure"
	CodeInvestigateStale Code = "investigate-stale"
	CodeConfirmPlan      Code = "confirm-plan"
	CodeCollectInputs    Code = "collect-inputs"
	CodeFixEligibility   Code = "fix-eligibility"
	CodeReviewPolicy     Code = "review-policy"
	CodeWaitAgent        Code = "wait-agent"
	CodeNone             Code = "none"
)

// AttentionReason is one attention signal. The set is closed and the constants
// are listed in the spec §5.3 order.
type AttentionReason string

// Attention reasons in spec §5.3 order (unknown last).
const (
	ReasonStale         AttentionReason = "stale"
	ReasonJobStuck      AttentionReason = "jobStuck"
	ReasonProgressStuck AttentionReason = "progressStuck"
	ReasonActionStuck   AttentionReason = "actionStuck"
	ReasonFailed        AttentionReason = "failed"
	ReasonIneligible    AttentionReason = "ineligible"
	ReasonCollecting    AttentionReason = "collecting"
	ReasonPolicy        AttentionReason = "policy"
	ReasonOpenAction    AttentionReason = "openAction"
	ReasonUnknown       AttentionReason = "unknown"
)

// Fact is a tri-state input: a known value or explicitly unknown. The zero
// value is unknown, so omitting a fact fails closed.
type Fact[T any] struct {
	Value T
	Known bool
}

// Known returns a known fact.
func Known[T any](value T) Fact[T] {
	return Fact[T]{Value: value, Known: true}
}

// Unknown returns an explicitly unknown fact. It is equivalent to the zero
// value and exists to make the intent visible at the call site.
func Unknown[T any]() Fact[T] {
	return Fact[T]{}
}

// Get returns the value and whether it is known.
func (f Fact[T]) Get() (T, bool) {
	return f.Value, f.Known
}

// Facts are the explicit inputs of the next-action projection. Every decision
// fact is a Fact: a zero-value field is unknown, never a default. StateReason
// is optional human detail from the Fleet projection and is never a decision
// input. Timestamps are optional; a zero time means absent and the
// NextActionSince fallback chain skips it.
type Facts struct {
	// State is the projected FleetRow.state (spec §2.2). It selects
	// fix-eligibility only; the other codes use their qualified facts.
	State Fact[string]
	// StateReason is the human reason from the Fleet projection (optional).
	StateReason string

	// PlanNeedsConfirm reports whether the plan is gated by P14 confirmation.
	PlanNeedsConfirm Fact[bool]
	// PlanConfirmed reports whether the current plan digest is confirmed.
	PlanConfirmed Fact[bool]

	// CollectionState is the collection phase state: collecting or ready.
	CollectionState Fact[string]

	// IneligibleBlocking reports a blocking ineligible reason for an entry.
	IneligibleBlocking Fact[bool]

	// PolicyReason is the release policy reason, empty when no policy limit
	// applies. The closed set is canary, fleetCap, pacing, backoff, and
	// retry-exhausted.
	PolicyReason Fact[string]

	// Liveness is the derived Agent liveness (spec §2.7): live, polling-only,
	// silent, never, or unknown. Silent and never select investigate-stale;
	// the stale attention reason is the separate stale flag.
	Liveness Fact[string]

	// Stale is the stale flag. It selects investigate-stale.
	Stale Fact[bool]
	// JobStuck, ProgressStuck, and ActionStuck add the +10 priority bonus and
	// their attention reasons; they do not select a code by themselves.
	JobStuck      Fact[bool]
	ProgressStuck Fact[bool]
	ActionStuck   Fact[bool]

	// LatestJobFailed reports the latest terminal job failed for an entry that
	// is still in the plan (the spec §5.2 review-failure condition, already
	// qualified by the caller).
	LatestJobFailed Fact[bool]

	// ActiveJob reports a non-terminal InstallJob for the host.
	ActiveJob Fact[bool]
	// ConfirmedPlanWaitingOnAgent reports a confirmed plan with steps waiting
	// for the Agent.
	ConfirmedPlanWaitingOnAgent Fact[bool]
	// OpenAction reports an open or acknowledged operator action.
	OpenAction Fact[bool]

	// StateSince is the time the current Fleet state was entered (O3).
	StateSince time.Time
	// OldestJobUpdatedAt is the updatedAt of the oldest non-terminal job.
	OldestJobUpdatedAt time.Time
	// LastSeenAt is the last Agent contact time.
	LastSeenAt time.Time
	// Now is the request time. It is the final NextActionSince fallback and
	// the only clock the projection uses.
	Now time.Time
}

// Projection is the deterministic next-action result for one host.
type Projection struct {
	// Code is the selected nextaction-v1 code.
	Code Code
	// Reason is a human explanation; clients must not parse it.
	Reason string
	// Priority is 0-100: the code base priority plus the stuck bonus.
	Priority int
	// AttentionReasons is the sorted, de-duplicated attention set.
	AttentionReasons []AttentionReason
	// NextActionSince is the UTC time the selected state was entered, using
	// the stateSince -> oldest job -> lastSeenAt -> now fallback chain.
	NextActionSince time.Time
}
