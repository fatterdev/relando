package pacing_test

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
)

func baseNow() time.Time {
	return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
}

func ptrTime(t time.Time) *time.Time { return &t }

func testPolicy() policy.ReleasePolicy {
	return policy.ReleasePolicy{
		CanaryPercent:       100,
		RetryBackoffSeconds: policy.DefaultRetryBackoffSeconds,
		MaxAttempts:         policy.DefaultMaxAttempts,
	}
}

func TestDecideSatisfiedNeverPaced(t *testing.T) {
	now := baseNow()
	in := pacing.Input{
		Policy: policy.ReleasePolicy{
			CanaryPercent:       100,
			MaxStartsPerDay:     1,
			MaxStartsPerHour:    1,
			RetryBackoffSeconds: 900,
			MaxAttempts:         5,
		},
		Now:            now,
		StartsToday:    100,
		StartsThisHour: 100,
		Attempts:       5,
		LastFailedAt:   ptrTime(now.Add(-time.Second)),
		Override:       &pacing.Override{Kind: pacing.OverridePacing},
		Satisfied:      true,
	}
	got := pacing.Decide(in)
	if !got.Admit || got.Reason != "" || got.NextEligibleAt != nil {
		t.Fatalf("satisfied host must be admitted with no reason, got %+v", got)
	}
}

func TestDecideUnlimited(t *testing.T) {
	got := pacing.Decide(pacing.Input{
		Policy: testPolicy(),
		Now:    baseNow(),
	})
	if !got.Admit || got.Reason != "" {
		t.Fatalf("unlimited policy should admit, got %+v", got)
	}
}

func TestDecideDayAndHourCaps(t *testing.T) {
	cases := []struct {
		name        string
		dayCap      int
		hourCap     int
		startsToday int
		startsHour  int
		wantAdmit   bool
		wantReason  pacing.Reason
	}{
		{"day below", 3, 0, 2, 0, true, ""},
		{"day at cap", 3, 0, 3, 0, false, pacing.ReasonPacing},
		{"day over cap", 3, 0, 4, 0, false, pacing.ReasonPacing},
		{"hour below", 0, 2, 0, 1, true, ""},
		{"hour at cap", 0, 2, 0, 2, false, pacing.ReasonPacing},
		{"hour over cap", 0, 2, 0, 3, false, pacing.ReasonPacing},
		{"both below", 5, 3, 4, 2, true, ""},
		{"hour exhausted first", 5, 3, 4, 3, false, pacing.ReasonPacing},
		{"day exhausted first", 5, 3, 5, 2, false, pacing.ReasonPacing},
		{"negative day fails closed", -1, 0, 0, 0, false, pacing.ReasonPacing},
		{"negative hour fails closed", 0, -1, 0, 0, false, pacing.ReasonPacing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol := testPolicy()
			pol.MaxStartsPerDay = tc.dayCap
			pol.MaxStartsPerHour = tc.hourCap
			got := pacing.Decide(pacing.Input{
				Policy:         pol,
				Now:            baseNow(),
				StartsToday:    tc.startsToday,
				StartsThisHour: tc.startsHour,
			})
			if got.Admit != tc.wantAdmit || got.Reason != tc.wantReason {
				t.Fatalf("got %+v want admit=%v reason=%q", got, tc.wantAdmit, tc.wantReason)
			}
		})
	}
}

func TestDecideOverrideWins(t *testing.T) {
	now := baseNow()
	pol := testPolicy()
	pol.MaxStartsPerDay = 1
	pol.MaxStartsPerHour = 1
	in := pacing.Input{
		Policy:         pol,
		Now:            now,
		StartsToday:    10,
		StartsThisHour: 10,
		Attempts:       5,
		LastFailedAt:   ptrTime(now.Add(-time.Minute)),
		Override: &pacing.Override{
			Kind:      pacing.OverrideCanary, // any kind wins, not only pacing
			Reason:    "operator approved",
			ExpiresAt: ptrTime(now.Add(time.Hour)),
		},
	}
	got := pacing.Decide(in)
	if !got.Admit || got.Reason != pacing.ReasonOverride {
		t.Fatalf("active override must win every gate, got %+v", got)
	}

	// An override expires at expiresAt, not after it. With no failure state
	// this is a first start, so the next gate is pacing.
	in.Attempts = 0
	in.LastFailedAt = nil
	in.NextEligibleAt = nil
	in.Override = &pacing.Override{ExpiresAt: ptrTime(now)}
	got = pacing.Decide(in)
	if got.Admit || got.Reason != pacing.ReasonPacing {
		t.Fatalf("expired-at-now override must be ignored, got %+v", got)
	}

	in.Override = &pacing.Override{ExpiresAt: ptrTime(now.Add(-time.Nanosecond))}
	got = pacing.Decide(in)
	if got.Admit || got.Reason != pacing.ReasonPacing {
		t.Fatalf("past override must be ignored, got %+v", got)
	}

	// A no-expiry override is active.
	in.Override = &pacing.Override{Kind: pacing.OverrideBackoff}
	got = pacing.Decide(in)
	if !got.Admit || got.Reason != pacing.ReasonOverride {
		t.Fatalf("no-expiry override must be active, got %+v", got)
	}

	// An expired override with exhausted attempts falls through to the
	// terminal retry state.
	in.Attempts = 5
	in.Override = &pacing.Override{ExpiresAt: ptrTime(now)}
	got = pacing.Decide(in)
	if got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("expired override must fall through to retry-exhausted, got %+v", got)
	}
}

func TestDecideBackoff(t *testing.T) {
	now := baseNow()
	cases := []struct {
		name           string
		attempts       int
		lastFailedAt   *time.Time
		nextEligibleAt *time.Time
		retrySeconds   int
		wantAdmit      bool
		wantReason     pacing.Reason
		wantNext       *time.Time
	}{
		{"no failure", 0, nil, nil, 900, true, "", nil},
		{"inside backoff", 1, ptrTime(now.Add(-899 * time.Second)), nil, 900, false, pacing.ReasonBackoff, ptrTime(now.Add(time.Second))},
		{"at eligibility", 1, ptrTime(now.Add(-900 * time.Second)), nil, 900, true, "", nil},
		{"past eligibility", 1, ptrTime(now.Add(-901 * time.Second)), nil, 900, true, "", nil},
		{"persisted future wins", 1, ptrTime(now.Add(-time.Hour)), ptrTime(now.Add(10 * time.Second)), 900, false, pacing.ReasonBackoff, ptrTime(now.Add(10 * time.Second))},
		{"persisted now is eligible", 1, ptrTime(now.Add(-time.Hour)), ptrTime(now), 900, true, "", nil},
		{"zero backoff is immediate", 1, ptrTime(now), nil, 0, true, "", nil},
		{"zero lastFailedAt is ignored", 1, ptrTime(time.Time{}), nil, 900, true, "", nil},
		{"zero nextEligibleAt is ignored", 1, ptrTime(now.Add(-time.Hour)), ptrTime(time.Time{}), 900, true, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol := testPolicy()
			pol.RetryBackoffSeconds = tc.retrySeconds
			got := pacing.Decide(pacing.Input{
				Policy:         pol,
				Now:            now,
				Attempts:       tc.attempts,
				LastFailedAt:   tc.lastFailedAt,
				NextEligibleAt: tc.nextEligibleAt,
			})
			if got.Admit != tc.wantAdmit || got.Reason != tc.wantReason {
				t.Fatalf("got %+v want admit=%v reason=%q", got, tc.wantAdmit, tc.wantReason)
			}
			if tc.wantNext == nil {
				if got.NextEligibleAt != nil {
					t.Fatalf("unexpected next eligible %v", got.NextEligibleAt)
				}
				return
			}
			if got.NextEligibleAt == nil || !got.NextEligibleAt.Equal(*tc.wantNext) {
				t.Fatalf("next eligible = %v want %v", got.NextEligibleAt, tc.wantNext)
			}
		})
	}
}

func TestDecideMaxAttempts(t *testing.T) {
	now := baseNow()
	base := pacing.Input{Policy: testPolicy(), Now: now}

	in := base
	in.Attempts = 4
	if got := pacing.Decide(in); !got.Admit || got.Reason != "" {
		t.Fatalf("attempt 4/5 should admit, got %+v", got)
	}

	in.Attempts = 5
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("attempt 5/5 should be retry-exhausted, got %+v", got)
	}

	in.Attempts = 6
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("attempt 6/5 should stay retry-exhausted, got %+v", got)
	}

	// Exhaustion is terminal until an override.
	in.Override = &pacing.Override{Kind: pacing.OverrideBackoff}
	if got := pacing.Decide(in); !got.Admit || got.Reason != pacing.ReasonOverride {
		t.Fatalf("override should clear exhaustion, got %+v", got)
	}
	in.Override = nil

	// A satisfied host is never blocked, even after exhaustion.
	in.Satisfied = true
	if got := pacing.Decide(in); !got.Admit || got.Reason != "" {
		t.Fatalf("satisfied host after exhaustion should admit, got %+v", got)
	}
	in.Satisfied = false

	// A manual retry is represented by resetting attempts (and the retry row);
	// the pacer itself only sees the reset state.
	in.Attempts = 0
	if got := pacing.Decide(in); !got.Admit {
		t.Fatalf("manual retry reset should admit, got %+v", got)
	}
}

func TestDecideRetryBypassesStartBudget(t *testing.T) {
	now := baseNow()
	pol := testPolicy()
	pol.MaxStartsPerDay = 1
	pol.MaxStartsPerHour = 1

	// A first start is paced.
	in := pacing.Input{
		Policy:         pol,
		Now:            now,
		StartsToday:    1,
		StartsThisHour: 1,
	}
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonPacing {
		t.Fatalf("first start must be paced, got %+v", got)
	}

	// A retry does not wait on the start budget (D5); it is admitted when its
	// backoff has elapsed even though both caps are full.
	in.Attempts = 1
	in.LastFailedAt = ptrTime(now.Add(-time.Hour))
	in.NextEligibleAt = ptrTime(now.Add(-time.Second))
	if got := pacing.Decide(in); !got.Admit || got.Reason != "" {
		t.Fatalf("retry must bypass the start budget, got %+v", got)
	}

	// The retry still respects its backoff schedule.
	in.NextEligibleAt = ptrTime(now.Add(time.Minute))
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonBackoff {
		t.Fatalf("retry must respect backoff, got %+v", got)
	}

	// Retry exhaustion is terminal and is checked before backoff: an exhausted
	// host is not merely "waiting" and must not flip to backoff when its timer
	// expires.
	in.Attempts = 5
	in.NextEligibleAt = ptrTime(now.Add(time.Hour))
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("retry-exhausted must precede backoff, got %+v", got)
	}
}

func TestDecideStartedHostSkipsStartBudget(t *testing.T) {
	now := baseNow()
	pol := testPolicy()
	pol.MaxStartsPerDay = 1
	pol.MaxStartsPerHour = 1

	// A host that already recorded its first start for the release is
	// mid-release: its own start must not make its next step wait on the
	// budget.
	in := pacing.Input{
		Policy: pol, Now: now, StartsToday: 1, StartsThisHour: 1, Started: true,
	}
	if got := pacing.Decide(in); !got.Admit || got.Reason != "" {
		t.Fatalf("started host must not be re-paced, got %+v", got)
	}

	// A started host with a failure projection is still a retry and follows
	// exhaustion/backoff, not the start budget.
	in.Attempts = 5
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("started retry must stay retry-exhausted, got %+v", got)
	}
	in.Attempts = 1
	in.NextEligibleAt = ptrTime(now.Add(time.Minute))
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonBackoff {
		t.Fatalf("started retry must respect backoff, got %+v", got)
	}

	// An override still wins over the started/retry state.
	in.Attempts = 5
	in.Override = &pacing.Override{Kind: pacing.OverridePacing}
	if got := pacing.Decide(in); !got.Admit || got.Reason != pacing.ReasonOverride {
		t.Fatalf("override must win over a started retry, got %+v", got)
	}
}

func TestDecideZeroValuePolicy(t *testing.T) {
	now := baseNow()
	in := pacing.Input{Now: now}
	// MaxAttempts 0 only happens for an unparsed policy; it must not mean
	// "exhaust every host immediately".
	if got := pacing.Decide(in); !got.Admit {
		t.Fatalf("zero-value policy should use the attempt default, got %+v", got)
	}
	in.Attempts = policy.DefaultMaxAttempts
	if got := pacing.Decide(in); got.Admit || got.Reason != pacing.ReasonRetryExhausted {
		t.Fatalf("zero-value policy should use maxAttempts=5, got %+v", got)
	}
}

func TestDeciderUsesClock(t *testing.T) {
	now := baseNow()
	calls := 0
	decider := pacing.Decider{Clock: func() time.Time {
		calls++
		return now
	}}
	in := pacing.Input{
		Policy:       testPolicy(),
		Now:          now.Add(24 * time.Hour), // must be ignored
		Attempts:     1,
		LastFailedAt: ptrTime(now.Add(-10 * time.Minute)),
	}
	got := decider.Decide(in)
	if calls != 1 {
		t.Fatalf("clock calls = %d want 1", calls)
	}
	if got.Admit || got.Reason != pacing.ReasonBackoff {
		t.Fatalf("decider must use the injected clock, got %+v", got)
	}

	// A nil clock leaves the explicit Now in place.
	in.Now = now
	got = (pacing.Decider{}).Decide(in)
	if got.Admit || got.Reason != pacing.ReasonBackoff {
		t.Fatalf("nil clock should use Input.Now, got %+v", got)
	}
}

func TestDayBoundsUTC(t *testing.T) {
	now := time.Date(2026, 11, 21, 23, 59, 59, 0, time.UTC)
	from, to := pacing.DayBounds(now)
	wantFrom := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	if !from.Equal(wantFrom) {
		t.Fatalf("day start = %v want %v", from, wantFrom)
	}
	if !to.Equal(now) {
		t.Fatalf("day end = %v want %v", to, now)
	}
	if from.Location() != time.UTC {
		t.Fatalf("day start location = %v want UTC", from.Location())
	}

	// A non-UTC caller is normalized to the UTC reporting day.
	loc := time.FixedZone("UTC+1", 3600)
	local := time.Date(2026, 11, 22, 0, 30, 0, 0, loc) // 2026-11-21 23:30 UTC
	from, to = pacing.DayBounds(local)
	if !from.Equal(wantFrom) {
		t.Fatalf("local day start = %v want %v", from, wantFrom)
	}
	if !to.Equal(local.UTC()) {
		t.Fatalf("local day end = %v want %v", to, local.UTC())
	}

	// Exactly at UTC midnight the day starts at that instant.
	midnight := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	from, _ = pacing.DayBounds(midnight)
	if !from.Equal(midnight) {
		t.Fatalf("midnight day start = %v want %v", from, midnight)
	}
}

func TestHourBoundsTrailing(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 30, 0, 0, time.UTC)
	from, to := pacing.HourBounds(now)
	if !from.Equal(now.Add(-time.Hour)) {
		t.Fatalf("hour start = %v want %v", from, now.Add(-time.Hour))
	}
	if !to.Equal(now) {
		t.Fatalf("hour end = %v want %v", to, now)
	}

	loc := time.FixedZone("UTC-5", -5*3600)
	local := now.In(loc)
	from, to = pacing.HourBounds(local)
	if !from.Equal(now.Add(-time.Hour)) || !to.Equal(now) {
		t.Fatalf("local bounds = (%v, %v] want (%v, %v]", from, to, now.Add(-time.Hour), now)
	}
}

func TestNextWindow(t *testing.T) {
	now := baseNow()
	nextMidnight := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	starts := []time.Time{now.Add(-30 * time.Minute), now.Add(-10 * time.Minute)}

	pol := policy.ReleasePolicy{
		MaxStartsPerDay:     2,
		MaxStartsPerHour:    1,
		RetryBackoffSeconds: policy.DefaultRetryBackoffSeconds,
		MaxAttempts:         policy.DefaultMaxAttempts,
	}
	// Day cap exhausted (next midnight) and hour cap exhausted (newest + 1h =
	// now+50m); both must clear, so the later one wins.
	if got := pacing.NextWindow(now, pol, 2, starts); got == nil || !got.Equal(nextMidnight) {
		t.Fatalf("both caps: got %v want %v", got, nextMidnight)
	}

	// Day only.
	polDay := pol
	polDay.MaxStartsPerHour = 0
	if got := pacing.NextWindow(now, polDay, 2, starts); got == nil || !got.Equal(nextMidnight) {
		t.Fatalf("day cap: got %v want %v", got, nextMidnight)
	}
	if got := pacing.NextWindow(now, polDay, 1, starts); got != nil {
		t.Fatalf("day cap not exhausted: got %v want nil", got)
	}

	// Hour only: cap 1 with two starts means both must expire; the newest
	// start's expiry is the last one.
	polHour := pol
	polHour.MaxStartsPerDay = 0
	if got := pacing.NextWindow(now, polHour, 0, starts); got == nil || !got.Equal(now.Add(50*time.Minute)) {
		t.Fatalf("hour cap 1: got %v want %v", got, now.Add(50*time.Minute))
	}
	// Cap 2 with two starts means only the oldest must expire.
	polHour.MaxStartsPerHour = 2
	if got := pacing.NextWindow(now, polHour, 0, starts); got == nil || !got.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("hour cap 2: got %v want %v", got, now.Add(30*time.Minute))
	}
	// Cap 3 is not exhausted.
	polHour.MaxStartsPerHour = 3
	if got := pacing.NextWindow(now, polHour, 0, starts); got != nil {
		t.Fatalf("hour cap 3: got %v want nil", got)
	}

	// Unordered input is sorted.
	polHour.MaxStartsPerHour = 2
	if got := pacing.NextWindow(now, polHour, 0, []time.Time{starts[1], starts[0]}); got == nil || !got.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("unordered hour starts: got %v want %v", got, now.Add(30*time.Minute))
	}

	// Entries outside the trailing hour are ignored; an entry exactly 60
	// minutes old has left the window.
	polHour.MaxStartsPerHour = 1
	if got := pacing.NextWindow(now, polHour, 0, []time.Time{now.Add(-2 * time.Hour), now.Add(-30 * time.Minute)}); got == nil || !got.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("outside entries: got %v want %v", got, now.Add(30*time.Minute))
	}
	if got := pacing.NextWindow(now, polHour, 0, []time.Time{now.Add(-time.Hour)}); got != nil {
		t.Fatalf("boundary start: got %v want nil", got)
	}
	if got := pacing.NextWindow(now, polHour, 0, []time.Time{now}); got == nil || !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("start at now: got %v want %v", got, now.Add(time.Hour))
	}

	// Unlimited and invalid caps produce no window.
	if got := pacing.NextWindow(now, policy.ReleasePolicy{}, 100, starts); got != nil {
		t.Fatalf("unlimited: got %v want nil", got)
	}
	polInvalid := polHour
	polInvalid.MaxStartsPerHour = -1
	if got := pacing.NextWindow(now, polInvalid, 0, starts); got != nil {
		t.Fatalf("negative cap: got %v want nil", got)
	}
}

func TestRetryAt(t *testing.T) {
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if got := pacing.RetryAt(base, 900); !got.Equal(base.Add(15 * time.Minute)) {
		t.Fatalf("RetryAt 900 = %v", got)
	}
	if got := pacing.RetryAt(base, 0); !got.Equal(base) {
		t.Fatalf("RetryAt 0 = %v", got)
	}
	if got := pacing.RetryAt(base, -1); !got.Equal(base) {
		t.Fatalf("RetryAt negative = %v", got)
	}
	if got := pacing.RetryAt(time.Time{}, 900); !got.IsZero() {
		t.Fatalf("RetryAt zero failure = %v want zero", got)
	}
	loc := time.FixedZone("UTC+1", 3600)
	got := pacing.RetryAt(base.In(loc), 60)
	if got.Location() != time.UTC {
		t.Fatalf("RetryAt location = %v want UTC", got.Location())
	}
	if !got.Equal(base.Add(time.Minute)) {
		t.Fatalf("RetryAt localized = %v", got)
	}
}

func TestOverrideActive(t *testing.T) {
	now := baseNow()
	if !(pacing.Override{}).Active(now) {
		t.Fatal("nil expiry must be active")
	}
	expiry := now.Add(time.Second)
	if !(pacing.Override{ExpiresAt: &expiry}).Active(now) {
		t.Fatal("future expiry must be active")
	}
	expiry = now
	if (pacing.Override{ExpiresAt: &expiry}).Active(now) {
		t.Fatal("expiry at now must be inactive")
	}
	expiry = now.Add(-time.Second)
	if (pacing.Override{ExpiresAt: &expiry}).Active(now) {
		t.Fatal("past expiry must be inactive")
	}
	zero := time.Time{}
	if (pacing.Override{ExpiresAt: &zero}).Active(now) {
		t.Fatal("zero expiry must be inactive")
	}
}

func TestValidOverrideKind(t *testing.T) {
	for _, kind := range []string{pacing.OverridePacing, pacing.OverrideBackoff, pacing.OverrideFleetCap, pacing.OverrideCanary} {
		if !pacing.ValidOverrideKind(kind) {
			t.Fatalf("%q should be valid", kind)
		}
	}
	for _, kind := range []string{"", "Pacing", "canary ", "other"} {
		if pacing.ValidOverrideKind(kind) {
			t.Fatalf("%q should be invalid", kind)
		}
	}
}

func TestOverrideWinsBeforeCallerWaveGates(t *testing.T) {
	// The pacer does not evaluate canary/fleetCap. The caller applies those
	// existing policy functions after checking for ReasonOverride. This test
	// pins that contract: canary 0 excludes the host, but an active override
	// still admits it, and the pacer itself never needs the wave result.
	now := baseNow()
	if policy.HostInCanary("rel-o4", "host-x", 0) {
		t.Fatal("canary 0 must exclude every host")
	}
	in := pacing.Input{
		Policy:   testPolicy(),
		Now:      now,
		Override: &pacing.Override{Kind: pacing.OverrideCanary},
	}
	if got := pacing.Decide(in); !got.Admit || got.Reason != pacing.ReasonOverride {
		t.Fatalf("override must be visible before the caller's canary gate, got %+v", got)
	}
	in.Override = nil
	if got := pacing.Decide(in); !got.Admit {
		t.Fatalf("without an override the pacer has no pacing/backoff objection, got %+v", got)
	}
}
