// Package pacing owns the O4 rollout admission decision: start budgets, retry
// backoff, retry exhaustion, and operator overrides.
//
// Decide is pure. It takes the decision instant and the counts/state the caller
// read from the store, and never calls time.Now. The admission order is:
//
//	override -> canary/fleetCap -> first-start pacing -> retry exhaustion -> backoff
//
// Canary and fleetCap are NOT reimplemented here. The caller applies
// policy.HostInCanary / policy.ApplyFleetCap first, except when Decide returns
// ReasonOverride: an active operator override wins over canary/fleetCap too.
// A host blocked by canary/fleetCap keeps the existing reason; the pacing or
// backoff reason only applies to an otherwise wave-admitted host.
//
// Pacing counts first starts only (D5). A host with a recorded failed attempt
// is a retry: it does not consume and does not wait on the day/hour budget; it
// is governed by retry exhaustion and backoff. A host with no failure state is
// a first start and goes through pacing, unless Input.Started says it already
// started this release (mid-release work is never re-paced). The caller reads
// rm.host_retry into Attempts/LastFailedAt/NextEligibleAt and the start
// presence into Started; an already-started host with no retry row is admitted
// without a budget check, not treated as a new start.
//
// Retry exhaustion is terminal: after maxAttempts the admission reason is
// retry-exhausted until an operator override or a manual retry reset. It is
// checked before backoff so an expired timer cannot make an exhausted host look
// merely delayed.
//
// Backoff is the spec's single fixed delay (policy.retryBackoffSeconds):
// nextEligibleAt = lastFailedAt + retryBackoffSeconds. Exponential backoff
// would require a new policy field (a multiplier/base and a persisted
// attempt-to-delay mapping); it is deliberately not invented here.
//
// Satisfied hosts are never paced: they have no work to admit, so Decide
// short-circuits before every gate, including an override.
//
// Wave ordering stays in policy.OrderHostsForRelease. The pacer is per-host and
// never sorts candidates, so it cannot introduce an alphabetical bias.
package pacing

import (
	"sort"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/policy"
)

// Reason is the Fleet-facing admission reason (O4). An empty Reason on an
// admitted decision means no gate applied.
type Reason string

const (
	// ReasonPacing means the release's day or trailing-hour start budget is
	// exhausted.
	ReasonPacing Reason = "pacing"
	// ReasonBackoff means the host is waiting for its retry eligibility time.
	ReasonBackoff Reason = "backoff"
	// ReasonRetryExhausted means the host consumed maxAttempts; only an
	// operator override or a manual retry reset can admit it again.
	ReasonRetryExhausted Reason = "retry-exhausted"
	// ReasonOverride means an active operator override admitted the host.
	ReasonOverride Reason = "override"
)

// Override kinds (spec §7.4). The kind records which gate the operator meant to
// override for audit/UI; any active override wins every gate in v1.
const (
	OverridePacing   = "pacing"
	OverrideBackoff  = "backoff"
	OverrideFleetCap = "fleetCap"
	OverrideCanary   = "canary"
)

// ValidOverrideKind reports whether kind is one of the four O4 override kinds.
func ValidOverrideKind(kind string) bool {
	switch kind {
	case OverridePacing, OverrideBackoff, OverrideFleetCap, OverrideCanary:
		return true
	default:
		return false
	}
}

// Override is an operator override for one host and release. Expiry is
// enforced here as well as in the store, so a stale row passed by a caller can
// never bypass a gate.
type Override struct {
	Kind      string
	Reason    string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt *time.Time
}

// Active reports whether the override is unexpired at now. An override expires
// at expiresAt: it is active strictly before that instant.
func (o Override) Active(now time.Time) bool {
	if o.ExpiresAt == nil {
		return true
	}
	return now.UTC().Before(o.ExpiresAt.UTC())
}

// Clock returns the current time. Decide never calls it; a Decider binds one
// for callers that do not want to thread Now through by hand.
type Clock func() time.Time

// SystemClock is the production UTC clock.
func SystemClock() Clock {
	return func() time.Time { return time.Now().UTC() }
}

// Decider binds a Clock to the pure decision. It is the injection adapter for
// callers that need one; tests should prefer the pure Decide with an explicit
// Now unless they are testing the clock wiring itself.
type Decider struct {
	Clock Clock
}

// Decide reads the clock (when set) and delegates to the pure Decide.
func (d Decider) Decide(in Input) Decision {
	if d.Clock != nil {
		in.Now = d.Clock()
	}
	return Decide(in)
}

// Input is the complete state for one admission decision. Counts are for the
// host's release: StartsToday counts first starts in the UTC reporting day,
// StartsThisHour counts first starts in the trailing 60 minutes. Retries are
// not starts and are represented by Attempts/LastFailedAt/NextEligibleAt.
type Input struct {
	// Policy should come from policy.ParseReleasePolicy so the documented
	// retryBackoffSeconds=900 and maxAttempts=5 defaults are applied. A
	// zero-value struct is handled defensively for MaxAttempts (0 is invalid,
	// so it falls back to 5), but RetryBackoffSeconds=0 is a valid explicit
	// "immediate" and is respected.
	Policy policy.ReleasePolicy
	Now    time.Time

	StartsToday    int
	StartsThisHour int

	// Attempts is the number of failed attempts already recorded. A zero value
	// means no failure is known, so the host is a first start and is paced; a
	// positive value (or a failure schedule) is a retry and bypasses pacing.
	Attempts int
	// LastFailedAt is when the most recent attempt failed, if any.
	LastFailedAt *time.Time
	// NextEligibleAt is the persisted retry schedule. When nil, Decide derives
	// it from LastFailedAt and Policy.RetryBackoffSeconds.
	NextEligibleAt *time.Time

	// Override is the active override row for the host/release, if one exists.
	// Decide also checks expiry, so an expired row is ignored.
	Override *Override
	// Started reports that the host already has a recorded first start for
	// the release. A started host with no failure state is mid-release: it
	// must not consume or wait on the first-start budget, so Decide skips the
	// pacing gates for it. A started host with failure state is a retry and
	// still follows retry exhaustion and backoff.
	Started bool
	// Satisfied short-circuits every gate: a satisfied host is never paced.
	Satisfied bool
}

// Decision is the admission result. Admit is true when the host may start.
// Reason is empty for a plain admission; otherwise it is the Fleet-facing gate
// that deferred the host, or ReasonOverride for an admission granted by an
// operator override. NextEligibleAt is set only for ReasonBackoff.
type Decision struct {
	Admit          bool
	Reason         Reason
	NextEligibleAt *time.Time
}

// Decide evaluates the O4 gates. Canary/fleetCap are applied by the caller (see
// the package documentation). A first start (no failure state) is paced; a
// retry (a recorded attempt or failure schedule) skips pacing and is governed
// by retry exhaustion then backoff (D5). The function is deterministic and
// reads no clock other than Input.Now.
func Decide(in Input) Decision {
	// A satisfied host has no work; never pace it.
	if in.Satisfied {
		return Decision{Admit: true}
	}
	now := in.Now.UTC()

	// An active override is an explicit operator action and wins every gate.
	// An expired override is ignored (fail closed to the normal gates).
	if in.Override != nil && in.Override.Active(now) {
		return Decision{Admit: true, Reason: ReasonOverride}
	}

	// D5: retries use backoff, not the start budget. A host is a retry when it
	// has a recorded failed attempt or any persisted failure schedule. An
	// inconsistent row (attempts=0 with a schedule) is treated as a retry so a
	// stale failure cannot bypass backoff as a "first start".
	isRetry := in.Attempts > 0 ||
		(in.LastFailedAt != nil && !in.LastFailedAt.IsZero()) ||
		(in.NextEligibleAt != nil && !in.NextEligibleAt.IsZero())

	if !isRetry {
		// Pacing applies to first starts only. A host already started for this
		// release (and with no failure state) is mid-release and must not be
		// blocked by the day/hour budget its own start contributed to.
		if !in.Started {
			// A negative cap is invalid; the comparison then always defers,
			// so a malformed policy fails closed instead of opening the fleet.
			if in.Policy.MaxStartsPerDay != 0 && in.StartsToday >= in.Policy.MaxStartsPerDay {
				return Decision{Admit: false, Reason: ReasonPacing}
			}
			if in.Policy.MaxStartsPerHour != 0 && in.StartsThisHour >= in.Policy.MaxStartsPerHour {
				return Decision{Admit: false, Reason: ReasonPacing}
			}
		}
	}

	// Retry exhaustion is terminal until an override or a manual retry reset.
	// A zero MaxAttempts only happens for a policy struct built in code without
	// parsing; use the documented default so it cannot exhaust every host.
	maxAttempts := in.Policy.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = policy.DefaultMaxAttempts
	}
	if in.Attempts >= maxAttempts {
		return Decision{Admit: false, Reason: ReasonRetryExhausted}
	}

	// Fixed-delay backoff. Prefer the persisted schedule; derive it from the
	// failure time for a row written before the schedule was persisted.
	next := in.NextEligibleAt
	if next != nil && next.IsZero() {
		next = nil
	}
	if next == nil && in.LastFailedAt != nil && !in.LastFailedAt.IsZero() {
		if derived := RetryAt(*in.LastFailedAt, in.Policy.RetryBackoffSeconds); !derived.IsZero() {
			next = &derived
		}
	}
	if next != nil && now.Before(next.UTC()) {
		eligible := next.UTC()
		return Decision{Admit: false, Reason: ReasonBackoff, NextEligibleAt: &eligible}
	}
	return Decision{Admit: true}
}

// RetryAt is the deterministic next-eligible instant for a failure at
// lastFailedAt under the fixed retryBackoffSeconds delay. A negative delay is
// treated as zero (immediate); the policy validator rejects negatives. A zero
// lastFailedAt returns the zero time (no failure), never a year-one schedule.
func RetryAt(lastFailedAt time.Time, retryBackoffSeconds int) time.Time {
	if lastFailedAt.IsZero() {
		return time.Time{}
	}
	if retryBackoffSeconds < 0 {
		retryBackoffSeconds = 0
	}
	return lastFailedAt.UTC().Add(time.Duration(retryBackoffSeconds) * time.Second)
}

// DayStart returns UTC midnight for now's reporting day. The reporting day is
// UTC in v1, regardless of the caller's time zone.
func DayStart(now time.Time) time.Time {
	u := now.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// DayBounds returns the UTC reporting-day interval [from, to] for now. A start
// exactly at UTC midnight is included. Count starts with a closed [from, to]
// query.
func DayBounds(now time.Time) (from, to time.Time) {
	u := now.UTC()
	return DayStart(u), u
}

// HourBounds returns the trailing 60-minute interval (from, to] for now. This
// is not a clock hour: a start exactly 60 minutes old has just left the window,
// while a start at now is included. Count starts with a left-open (from, to]
// query.
func HourBounds(now time.Time) (from, to time.Time) {
	u := now.UTC()
	return u.Add(-time.Hour), u
}

// NextWindow returns the first instant at which the release's day/hour start
// budget admits another start, or nil when no cap is currently exhausted.
//
// startsToday is the closed reporting-day count. hourStarts may be unordered
// and may contain entries outside the trailing hour; NextWindow filters to
// (now-1h, now] itself so a caller cannot widen the window by accident. A
// negative cap is invalid and yields no window (the policy validator rejects
// it; admission fails closed).
func NextWindow(now time.Time, pol policy.ReleasePolicy, startsToday int, hourStarts []time.Time) *time.Time {
	now = now.UTC()
	var next *time.Time

	if pol.MaxStartsPerDay > 0 && startsToday >= pol.MaxStartsPerDay {
		// The UTC day resets at the next midnight.
		t := DayStart(now).Add(24 * time.Hour)
		next = &t
	}

	if pol.MaxStartsPerHour > 0 {
		cutoff := now.Add(-time.Hour)
		inWindow := make([]time.Time, 0, len(hourStarts))
		for _, s := range hourStarts {
			s = s.UTC()
			if s.After(cutoff) && !s.After(now) {
				inWindow = append(inWindow, s)
			}
		}
		sort.Slice(inWindow, func(i, j int) bool {
			return inWindow[i].Before(inWindow[j])
		})
		if len(inWindow) >= pol.MaxStartsPerHour {
			// To admit one more start the count must drop below the cap. The
			// (len-cap+1)-th oldest start is the one whose expiry opens the
			// window, i.e. index len-cap in the ascending slice.
			idx := len(inWindow) - pol.MaxStartsPerHour
			t := inWindow[idx].Add(time.Hour)
			if next == nil || t.After(*next) {
				next = &t
			}
		}
	}
	return next
}
