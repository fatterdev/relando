package nextaction

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

// baseFacts is a fully known, quiet host: no trigger, no attention, no stuck
// signal. Every golden case mutates only the facts it exercises, so a missing
// mutation shows up as an unexpected unknown rather than a silent default.
func baseFacts() Facts {
	return Facts{
		State:                       Known("partial"),
		PlanNeedsConfirm:            Known(false),
		PlanConfirmed:               Known(false),
		CollectionState:             Known("ready"),
		IneligibleBlocking:          Known(false),
		PolicyReason:                Known(""),
		Liveness:                    Known("live"),
		Stale:                       Known(false),
		JobStuck:                    Known(false),
		ProgressStuck:               Known(false),
		ActionStuck:                 Known(false),
		LatestJobFailed:             Known(false),
		ActiveJob:                   Known(false),
		ConfirmedPlanWaitingOnAgent: Known(false),
		OpenAction:                  Known(false),
		Now:                         testNow,
	}
}

type projectionWant struct {
	code      Code
	reason    string
	priority  int
	attention []AttentionReason
	since     time.Time
}

func assertProjection(t *testing.T, got Projection, want projectionWant) {
	t.Helper()
	if got.Code != want.code {
		t.Errorf("code = %q, want %q", got.Code, want.code)
	}
	if got.Reason != want.reason {
		t.Errorf("reason = %q, want %q", got.Reason, want.reason)
	}
	if got.Priority != want.priority {
		t.Errorf("priority = %d, want %d", got.Priority, want.priority)
	}
	if len(want.attention) == 0 {
		if got.AttentionReasons == nil || len(got.AttentionReasons) != 0 {
			t.Errorf("attention = %v, want empty non-nil", got.AttentionReasons)
		}
	} else if !reflect.DeepEqual(got.AttentionReasons, want.attention) {
		t.Errorf("attention = %v, want %v", got.AttentionReasons, want.attention)
	}
	if !got.NextActionSince.Equal(want.since) {
		t.Errorf("nextActionSince = %s, want %s", got.NextActionSince, want.since)
	}
	if !got.NextActionSince.IsZero() && got.NextActionSince.Location() != time.UTC {
		t.Errorf("nextActionSince location = %s, want UTC", got.NextActionSince.Location())
	}
}

func TestVersion(t *testing.T) {
	if Version != "nextaction-v1" {
		t.Fatalf("Version = %q, want nextaction-v1", Version)
	}
}

func TestCodeVocabulary(t *testing.T) {
	cases := []struct {
		code Code
		want string
	}{
		{CodeReviewFailure, "review-failure"},
		{CodeInvestigateStale, "investigate-stale"},
		{CodeConfirmPlan, "confirm-plan"},
		{CodeCollectInputs, "collect-inputs"},
		{CodeFixEligibility, "fix-eligibility"},
		{CodeReviewPolicy, "review-policy"},
		{CodeWaitAgent, "wait-agent"},
		{CodeNone, "none"},
	}
	seen := make(map[Code]struct{}, len(cases))
	for _, tc := range cases {
		if string(tc.code) != tc.want {
			t.Errorf("code %q = %q, want %q", tc.code, string(tc.code), tc.want)
		}
		if _, ok := seen[tc.code]; ok {
			t.Errorf("duplicate code %q", tc.code)
		}
		seen[tc.code] = struct{}{}
	}
	if len(seen) != len(codeSpecs) {
		t.Fatalf("vocabulary has %d codes, table has %d", len(seen), len(codeSpecs))
	}
	for _, spec := range codeSpecs {
		if _, ok := seen[spec.code]; !ok {
			t.Errorf("code table carries unlisted code %q", spec.code)
		}
	}
}

func TestCodeTable(t *testing.T) {
	want := []struct {
		code     Code
		ordinal  int
		priority int
	}{
		{CodeReviewFailure, 1, 90},
		{CodeInvestigateStale, 2, 80},
		{CodeConfirmPlan, 3, 70},
		{CodeCollectInputs, 4, 60},
		{CodeFixEligibility, 5, 50},
		{CodeReviewPolicy, 6, 40},
		{CodeWaitAgent, 7, 20},
		{CodeNone, 8, 0},
	}
	if len(codeSpecs) != len(want) {
		t.Fatalf("code table has %d rows, want %d", len(codeSpecs), len(want))
	}
	for i, row := range want {
		spec, ok := specFor(row.code)
		if !ok {
			t.Fatalf("code table is missing %q", row.code)
		}
		if spec.ordinal != row.ordinal || spec.priority != row.priority {
			t.Errorf("%q = ordinal %d priority %d, want ordinal %d priority %d",
				row.code, spec.ordinal, spec.priority, row.ordinal, row.priority)
		}
		if codeSpecs[i].code != row.code {
			t.Errorf("code table[%d] = %q, want %q", i, codeSpecs[i].code, row.code)
		}
	}
}

func TestSpecForUnknownCode(t *testing.T) {
	if _, ok := specFor(Code("not-a-code")); ok {
		t.Fatal("specFor accepted an unknown code")
	}
}

func TestAttentionVocabulary(t *testing.T) {
	cases := []struct {
		reason AttentionReason
		want   string
	}{
		{ReasonStale, "stale"},
		{ReasonJobStuck, "jobStuck"},
		{ReasonProgressStuck, "progressStuck"},
		{ReasonActionStuck, "actionStuck"},
		{ReasonFailed, "failed"},
		{ReasonIneligible, "ineligible"},
		{ReasonCollecting, "collecting"},
		{ReasonPolicy, "policy"},
		{ReasonOpenAction, "openAction"},
		{ReasonUnknown, "unknown"},
	}
	if len(attentionOrder) != len(cases) {
		t.Fatalf("attention order has %d reasons, want %d", len(attentionOrder), len(cases))
	}
	for i, tc := range cases {
		if attentionOrder[i] != tc.reason {
			t.Errorf("attention order[%d] = %q, want %q", i, attentionOrder[i], tc.reason)
		}
		if string(tc.reason) != tc.want {
			t.Errorf("reason %q = %q, want %q", tc.reason, string(tc.reason), tc.want)
		}
	}
}

func TestFact(t *testing.T) {
	var zero Fact[int]
	if zero.Known {
		t.Fatal("zero Fact is known, want unknown")
	}
	if value, ok := zero.Get(); ok || value != 0 {
		t.Fatalf("zero Get = (%d, %v), want (0, false)", value, ok)
	}

	known := Known("live")
	if !known.Known || known.Value != "live" {
		t.Fatalf("Known fact = %+v, want live/known", known)
	}
	if value, ok := known.Get(); !ok || value != "live" {
		t.Fatalf("Known Get = (%q, %v), want (live, true)", value, ok)
	}

	unknown := Unknown[bool]()
	if unknown.Known {
		t.Fatal("Unknown fact is known")
	}
}

func TestProjectGolden(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Facts)
		want   projectionWant
	}{
		{
			name: "none",
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			name: "review-failure with detail",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.StateReason = "exit code 1"
				f.LatestJobFailed = Known(true)
			},
			want: projectionWant{
				code:      CodeReviewFailure,
				reason:    "latest job failed; review the failure: exit code 1",
				priority:  90,
				attention: []AttentionReason{ReasonFailed},
				since:     testNow,
			},
		},
		{
			name: "review-failure without detail",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.LatestJobFailed = Known(true)
			},
			want: projectionWant{
				code:      CodeReviewFailure,
				reason:    reasonReviewFailure,
				priority:  90,
				attention: []AttentionReason{ReasonFailed},
				since:     testNow,
			},
		},
		{
			// The fact is already qualified ("entry still in the plan"); the
			// projection does not re-derive it from FleetRow.state.
			name: "review-failure on a partial host",
			mutate: func(f *Facts) {
				f.State = Known("partial")
				f.LatestJobFailed = Known(true)
			},
			want: projectionWant{
				code:      CodeReviewFailure,
				reason:    reasonReviewFailure,
				priority:  90,
				attention: []AttentionReason{ReasonFailed},
				since:     testNow,
			},
		},
		{
			name: "investigate-stale from the stale flag",
			mutate: func(f *Facts) {
				f.Stale = Known(true)
			},
			want: projectionWant{
				code:      CodeInvestigateStale,
				reason:    reasonStale,
				priority:  80,
				attention: []AttentionReason{ReasonStale},
				since:     testNow,
			},
		},
		{
			name: "investigate-stale from silent liveness",
			mutate: func(f *Facts) {
				f.Liveness = Known("silent")
			},
			want: projectionWant{
				code:     CodeInvestigateStale,
				reason:   reasonSilent,
				priority: 80,
				since:    testNow,
			},
		},
		{
			name: "investigate-stale from never-seen liveness",
			mutate: func(f *Facts) {
				f.Liveness = Known("never")
			},
			want: projectionWant{
				code:     CodeInvestigateStale,
				reason:   reasonNever,
				priority: 80,
				since:    testNow,
			},
		},
		{
			name: "investigate-stale stale and silent",
			mutate: func(f *Facts) {
				f.Stale = Known(true)
				f.Liveness = Known("silent")
			},
			want: projectionWant{
				code:      CodeInvestigateStale,
				reason:    reasonStaleAndNotReporting,
				priority:  80,
				attention: []AttentionReason{ReasonStale},
				since:     testNow,
			},
		},
		{
			name: "confirm-plan",
			mutate: func(f *Facts) {
				f.State = Known("pending-confirm")
				f.PlanNeedsConfirm = Known(true)
			},
			want: projectionWant{
				code:     CodeConfirmPlan,
				reason:   reasonConfirmPlan,
				priority: 70,
				since:    testNow,
			},
		},
		{
			// P14 gates the whole plan even when other entries still have
			// steps; the fact, not FleetRow.state, selects the code.
			name: "confirm-plan on a partial host",
			mutate: func(f *Facts) {
				f.State = Known("partial")
				f.PlanNeedsConfirm = Known(true)
			},
			want: projectionWant{
				code:     CodeConfirmPlan,
				reason:   reasonConfirmPlan,
				priority: 70,
				since:    testNow,
			},
		},
		{
			name: "confirm-plan already confirmed",
			mutate: func(f *Facts) {
				f.PlanNeedsConfirm = Known(true)
				f.PlanConfirmed = Known(true)
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			name: "collect-inputs",
			mutate: func(f *Facts) {
				f.State = Known("collecting")
				f.CollectionState = Known("collecting")
				f.StateReason = "sql.version"
			},
			want: projectionWant{
				code:      CodeCollectInputs,
				reason:    "collecting required host inputs: sql.version",
				priority:  60,
				attention: []AttentionReason{ReasonCollecting},
				since:     testNow,
			},
		},
		{
			// The §5.2 condition is collectionState=collecting, not the Fleet
			// state; a partial host can still need an input.
			name: "collect-inputs on a partial host",
			mutate: func(f *Facts) {
				f.State = Known("partial")
				f.CollectionState = Known("collecting")
				f.StateReason = "sql.version"
			},
			want: projectionWant{
				code:      CodeCollectInputs,
				reason:    "collecting required host inputs: sql.version",
				priority:  60,
				attention: []AttentionReason{ReasonCollecting},
				since:     testNow,
			},
		},
		{
			name: "fix-eligibility",
			mutate: func(f *Facts) {
				f.State = Known("ineligible")
				f.IneligibleBlocking = Known(true)
				f.StateReason = "entry-1: missing capability"
			},
			want: projectionWant{
				code:      CodeFixEligibility,
				reason:    "host is ineligible: entry-1: missing capability",
				priority:  50,
				attention: []AttentionReason{ReasonIneligible},
				since:     testNow,
			},
		},
		{
			// A partial host with a blocking ineligible entry is not in the
			// ineligible Fleet state; the chip surfaces the blocker while the
			// plan still has work.
			name: "ineligible attention without the ineligible state",
			mutate: func(f *Facts) {
				f.State = Known("partial")
				f.IneligibleBlocking = Known(true)
			},
			want: projectionWant{
				code:      CodeNone,
				reason:    reasonNone,
				attention: []AttentionReason{ReasonIneligible},
				since:     testNow,
			},
		},
		{
			name: "ineligible state without a blocking reason",
			mutate: func(f *Facts) {
				f.State = Known("ineligible")
				f.IneligibleBlocking = Known(false)
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			name: "wait-agent for an active job",
			mutate: func(f *Facts) {
				f.State = Known("installing")
				f.ActiveJob = Known(true)
			},
			want: projectionWant{
				code:     CodeWaitAgent,
				reason:   reasonActiveJob,
				priority: 20,
				since:    testNow,
			},
		},
		{
			name: "wait-agent for a confirmed plan",
			mutate: func(f *Facts) {
				f.State = Known("queued")
				f.ConfirmedPlanWaitingOnAgent = Known(true)
			},
			want: projectionWant{
				code:     CodeWaitAgent,
				reason:   reasonConfirmedWaiting,
				priority: 20,
				since:    testNow,
			},
		},
		{
			name: "wait-agent for both signals",
			mutate: func(f *Facts) {
				f.ActiveJob = Known(true)
				f.ConfirmedPlanWaitingOnAgent = Known(true)
			},
			want: projectionWant{
				code:     CodeWaitAgent,
				reason:   reasonActiveAndConfirmed,
				priority: 20,
				since:    testNow,
			},
		},
		{
			name: "open action is attention only",
			mutate: func(f *Facts) {
				f.OpenAction = Known(true)
			},
			want: projectionWant{
				code:      CodeNone,
				reason:    reasonNone,
				attention: []AttentionReason{ReasonOpenAction},
				since:     testNow,
			},
		},
		{
			name: "polling-only liveness is not stale",
			mutate: func(f *Facts) {
				f.Liveness = Known("polling-only")
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			// State alone is not a failure fact; the caller qualifies the
			// latest terminal job. A stale FleetRow.state must not invent it.
			name: "failed state without a failed job fact",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.LatestJobFailed = Known(false)
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			// The explicit collection fact wins over the FleetRow.state.
			name: "collecting state with ready collection",
			mutate: func(f *Facts) {
				f.State = Known("collecting")
				f.CollectionState = Known("ready")
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
		{
			name: "missing state is known and quiet",
			mutate: func(f *Facts) {
				f.State = Known("missing")
			},
			want: projectionWant{code: CodeNone, reason: reasonNone, since: testNow},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			if tc.mutate != nil {
				tc.mutate(&facts)
			}
			assertProjection(t, Project(facts), tc.want)
		})
	}
}

// TestProjectFleetStates sweeps the closed §2.2 state set with every other
// fact quiet. No state alone selects a code; the decision comes from the
// qualified facts (failed job, collection, blocking eligibility, plan gate).
func TestProjectFleetStates(t *testing.T) {
	states := []string{
		"satisfied", "partial", "missing", "ineligible", "collecting",
		"installing", "reboot-pending", "pending-confirm", "queued",
		"failed", "lease-held",
	}
	for _, state := range states {
		t.Run(state, func(t *testing.T) {
			facts := baseFacts()
			facts.State = Known(state)
			assertProjection(t, Project(facts), projectionWant{
				code:   CodeNone,
				reason: reasonNone,
				since:  testNow,
			})
		})
	}
}

// allTriggers enables every code candidate at once.
func allTriggers(f *Facts) {
	f.State = Known("ineligible")
	f.PlanNeedsConfirm = Known(true)
	f.CollectionState = Known("collecting")
	f.IneligibleBlocking = Known(true)
	f.PolicyReason = Known("canary")
	f.ActiveJob = Known(true)
	f.LatestJobFailed = Known(true)
	f.Stale = Known(true)
}

func TestProjectPriorityLadder(t *testing.T) {
	tests := []struct {
		name         string
		mutate       func(*Facts)
		wantCode     Code
		wantPriority int
	}{
		{
			name:         "review-failure wins",
			mutate:       allTriggers,
			wantCode:     CodeReviewFailure,
			wantPriority: 90,
		},
		{
			name: "investigate-stale wins without a failure",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
			},
			wantCode:     CodeInvestigateStale,
			wantPriority: 80,
		},
		{
			name: "confirm-plan wins without stale",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
			},
			wantCode:     CodeConfirmPlan,
			wantPriority: 70,
		},
		{
			name: "collect-inputs wins without confirmation",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
				f.PlanNeedsConfirm = Known(false)
			},
			wantCode:     CodeCollectInputs,
			wantPriority: 60,
		},
		{
			name: "fix-eligibility wins without collection",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
				f.PlanNeedsConfirm = Known(false)
				f.CollectionState = Known("ready")
			},
			wantCode:     CodeFixEligibility,
			wantPriority: 50,
		},
		{
			name: "review-policy wins without ineligible",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
				f.PlanNeedsConfirm = Known(false)
				f.CollectionState = Known("ready")
				f.IneligibleBlocking = Known(false)
			},
			wantCode:     CodeReviewPolicy,
			wantPriority: 40,
		},
		{
			name: "wait-agent wins without policy",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
				f.PlanNeedsConfirm = Known(false)
				f.CollectionState = Known("ready")
				f.IneligibleBlocking = Known(false)
				f.PolicyReason = Known("")
			},
			wantCode:     CodeWaitAgent,
			wantPriority: 20,
		},
		{
			name: "none when every candidate is off",
			mutate: func(f *Facts) {
				allTriggers(f)
				f.LatestJobFailed = Known(false)
				f.Stale = Known(false)
				f.Liveness = Known("live")
				f.PlanNeedsConfirm = Known(false)
				f.CollectionState = Known("ready")
				f.IneligibleBlocking = Known(false)
				f.PolicyReason = Known("")
				f.ActiveJob = Known(false)
			},
			wantCode:     CodeNone,
			wantPriority: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			got := Project(facts)
			if got.Code != tc.wantCode || got.Priority != tc.wantPriority {
				t.Fatalf("Project = (%q, %d), want (%q, %d)",
					got.Code, got.Priority, tc.wantCode, tc.wantPriority)
			}
		})
	}
}

func TestProjectPolicyReasons(t *testing.T) {
	tests := []struct {
		reason string
		label  string
	}{
		{"canary", "canary rollout"},
		{"fleetCap", "fleet cap"},
		{"pacing", "start budget"},
		{"backoff", "retry backoff"},
		{"retry-exhausted", "retry attempts exhausted"},
	}
	for _, tc := range tests {
		t.Run(tc.reason, func(t *testing.T) {
			facts := baseFacts()
			facts.PolicyReason = Known(tc.reason)
			assertProjection(t, Project(facts), projectionWant{
				code:      CodeReviewPolicy,
				reason:    reasonPolicyPrefix + tc.label,
				priority:  40,
				attention: []AttentionReason{ReasonPolicy},
				since:     testNow,
			})
		})
	}
}

func TestProjectStuckBonus(t *testing.T) {
	tests := []struct {
		name         string
		mutate       func(*Facts)
		wantCode     Code
		wantPriority int
	}{
		{
			name: "review-failure + jobStuck",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.LatestJobFailed = Known(true)
				f.JobStuck = Known(true)
			},
			wantCode:     CodeReviewFailure,
			wantPriority: 100,
		},
		{
			name: "investigate-stale + progressStuck",
			mutate: func(f *Facts) {
				f.Stale = Known(true)
				f.ProgressStuck = Known(true)
			},
			wantCode:     CodeInvestigateStale,
			wantPriority: 90,
		},
		{
			name: "confirm-plan + actionStuck",
			mutate: func(f *Facts) {
				f.PlanNeedsConfirm = Known(true)
				f.ActionStuck = Known(true)
			},
			wantCode:     CodeConfirmPlan,
			wantPriority: 80,
		},
		{
			name: "collect-inputs + jobStuck",
			mutate: func(f *Facts) {
				f.CollectionState = Known("collecting")
				f.JobStuck = Known(true)
			},
			wantCode:     CodeCollectInputs,
			wantPriority: 70,
		},
		{
			name: "fix-eligibility + progressStuck",
			mutate: func(f *Facts) {
				f.State = Known("ineligible")
				f.IneligibleBlocking = Known(true)
				f.ProgressStuck = Known(true)
			},
			wantCode:     CodeFixEligibility,
			wantPriority: 60,
		},
		{
			name: "review-policy + actionStuck",
			mutate: func(f *Facts) {
				f.PolicyReason = Known("canary")
				f.ActionStuck = Known(true)
			},
			wantCode:     CodeReviewPolicy,
			wantPriority: 50,
		},
		{
			name: "wait-agent + jobStuck",
			mutate: func(f *Facts) {
				f.ActiveJob = Known(true)
				f.JobStuck = Known(true)
			},
			wantCode:     CodeWaitAgent,
			wantPriority: 30,
		},
		{
			name: "none + actionStuck",
			mutate: func(f *Facts) {
				f.ActionStuck = Known(true)
			},
			wantCode:     CodeNone,
			wantPriority: 10,
		},
		{
			name: "review-failure + every stuck flag is capped",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.LatestJobFailed = Known(true)
				f.JobStuck = Known(true)
				f.ProgressStuck = Known(true)
				f.ActionStuck = Known(true)
			},
			wantCode:     CodeReviewFailure,
			wantPriority: 100,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			got := Project(facts)
			if got.Code != tc.wantCode || got.Priority != tc.wantPriority {
				t.Fatalf("Project = (%q, %d), want (%q, %d)",
					got.Code, got.Priority, tc.wantCode, tc.wantPriority)
			}
		})
	}
}

func TestWithStuckBonus(t *testing.T) {
	tests := []struct {
		in   int
		want int
	}{
		{0, 10},
		{20, 30},
		{90, 100},
		{95, 100},
		{100, 100},
	}
	for _, tc := range tests {
		if got := withStuckBonus(tc.in); got != tc.want {
			t.Errorf("withStuckBonus(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestSelectCode(t *testing.T) {
	t.Run("highest priority wins", func(t *testing.T) {
		got := selectCode([]candidate{
			{spec: codeSpec{code: CodeReviewFailure, ordinal: 1, priority: 90}, selected: true},
			{spec: codeSpec{code: CodeConfirmPlan, ordinal: 3, priority: 70}, selected: true},
		})
		if got.spec.code != CodeReviewFailure {
			t.Fatalf("code = %q, want review-failure", got.spec.code)
		}
	})

	t.Run("tie uses the lower ordinal", func(t *testing.T) {
		// Synthetic equal priorities: the production table has no tie, so the
		// A6 rule is exercised directly.
		got := selectCode([]candidate{
			{spec: codeSpec{code: CodeCollectInputs, ordinal: 4, priority: 70}, selected: true},
			{spec: codeSpec{code: CodeConfirmPlan, ordinal: 3, priority: 70}, selected: true},
		})
		if got.spec.code != CodeConfirmPlan {
			t.Fatalf("code = %q, want confirm-plan (lower ordinal)", got.spec.code)
		}
	})

	t.Run("unselected candidates are ignored", func(t *testing.T) {
		got := selectCode([]candidate{
			{spec: codeSpec{code: CodeReviewFailure, ordinal: 1, priority: 90}, selected: false},
		})
		if got.spec.code != CodeNone {
			t.Fatalf("code = %q, want none", got.spec.code)
		}
	})

	t.Run("empty candidates return none", func(t *testing.T) {
		got := selectCode(nil)
		if got.spec.code != CodeNone || got.reason != reasonNone || got.spec.priority != 0 {
			t.Fatalf("selectCode(nil) = %+v, want none/0/%q", got, reasonNone)
		}
	})
}

func TestProjectUnknownFacts(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*Facts)
		wantUnknown []string
	}{
		{
			name:        "state missing",
			mutate:      func(f *Facts) { f.State = Unknown[string]() },
			wantUnknown: []string{factState},
		},
		{
			name:        "state unrecognized",
			mutate:      func(f *Facts) { f.State = Known("bogus") },
			wantUnknown: []string{factState},
		},
		{
			name:        "plan needs confirm missing",
			mutate:      func(f *Facts) { f.PlanNeedsConfirm = Unknown[bool]() },
			wantUnknown: []string{factPlan},
		},
		{
			name:        "plan confirmed missing",
			mutate:      func(f *Facts) { f.PlanConfirmed = Unknown[bool]() },
			wantUnknown: []string{factPlan},
		},
		{
			name:        "collection missing",
			mutate:      func(f *Facts) { f.CollectionState = Unknown[string]() },
			wantUnknown: []string{factCollection},
		},
		{
			name:        "collection unrecognized",
			mutate:      func(f *Facts) { f.CollectionState = Known("bogus") },
			wantUnknown: []string{factCollection},
		},
		{
			name:        "eligibility missing",
			mutate:      func(f *Facts) { f.IneligibleBlocking = Unknown[bool]() },
			wantUnknown: []string{factEligibility},
		},
		{
			name:        "policy missing",
			mutate:      func(f *Facts) { f.PolicyReason = Unknown[string]() },
			wantUnknown: []string{factPolicy},
		},
		{
			name:        "policy unrecognized",
			mutate:      func(f *Facts) { f.PolicyReason = Known("bogus") },
			wantUnknown: []string{factPolicy},
		},
		{
			name:        "liveness missing",
			mutate:      func(f *Facts) { f.Liveness = Unknown[string]() },
			wantUnknown: []string{factLiveness},
		},
		{
			name:        "liveness unknown value",
			mutate:      func(f *Facts) { f.Liveness = Known("unknown") },
			wantUnknown: []string{factLiveness},
		},
		{
			name:        "stale missing",
			mutate:      func(f *Facts) { f.Stale = Unknown[bool]() },
			wantUnknown: []string{factStale},
		},
		{
			name:        "job stuck missing",
			mutate:      func(f *Facts) { f.JobStuck = Unknown[bool]() },
			wantUnknown: []string{factJobStuck},
		},
		{
			name:        "progress stuck missing",
			mutate:      func(f *Facts) { f.ProgressStuck = Unknown[bool]() },
			wantUnknown: []string{factProgressStuck},
		},
		{
			name:        "action stuck missing",
			mutate:      func(f *Facts) { f.ActionStuck = Unknown[bool]() },
			wantUnknown: []string{factActionStuck},
		},
		{
			name:        "latest job failed missing",
			mutate:      func(f *Facts) { f.LatestJobFailed = Unknown[bool]() },
			wantUnknown: []string{factLatestJobFailed},
		},
		{
			name:        "active job missing",
			mutate:      func(f *Facts) { f.ActiveJob = Unknown[bool]() },
			wantUnknown: []string{factActiveJob},
		},
		{
			name:        "confirmed plan waiting missing",
			mutate:      func(f *Facts) { f.ConfirmedPlanWaitingOnAgent = Unknown[bool]() },
			wantUnknown: []string{factConfirmedPlanWaitingOnAgent},
		},
		{
			name:        "open action missing",
			mutate:      func(f *Facts) { f.OpenAction = Unknown[bool]() },
			wantUnknown: []string{factOpenAction},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			names := append([]string(nil), tc.wantUnknown...)
			sort.Strings(names)
			assertProjection(t, Project(facts), projectionWant{
				code:      CodeNone,
				reason:    reasonUnknownNone + reasonUnknownFactsSeparator + strings.Join(names, ", "),
				priority:  0,
				attention: []AttentionReason{ReasonUnknown},
				since:     testNow,
			})
		})
	}
}

func TestProjectZeroFactsFailsClosed(t *testing.T) {
	names := []string{
		factActionStuck,
		factActiveJob,
		factCollection,
		factConfirmedPlanWaitingOnAgent,
		factEligibility,
		factJobStuck,
		factLatestJobFailed,
		factLiveness,
		factOpenAction,
		factPlan,
		factPolicy,
		factProgressStuck,
		factStale,
		factState,
	}
	sort.Strings(names)
	want := Projection{
		Code:             CodeNone,
		Reason:           reasonUnknownNone + reasonUnknownFactsSeparator + strings.Join(names, ", "),
		Priority:         0,
		AttentionReasons: []AttentionReason{ReasonUnknown},
		NextActionSince:  time.Time{},
	}
	got := Project(Facts{})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Project(Facts{}) = %+v, want %+v", got, want)
	}
}

func TestProjectKnownBlockingWithUnknownFacts(t *testing.T) {
	t.Run("known failure survives an unknown plan", func(t *testing.T) {
		facts := baseFacts()
		facts.LatestJobFailed = Known(true)
		facts.PlanNeedsConfirm = Unknown[bool]()
		assertProjection(t, Project(facts), projectionWant{
			code:      CodeReviewFailure,
			reason:    reasonReviewFailure,
			priority:  90,
			attention: []AttentionReason{ReasonFailed, ReasonUnknown},
			since:     testNow,
		})
	})

	t.Run("unknown stuck flag does not add the bonus", func(t *testing.T) {
		facts := baseFacts()
		facts.LatestJobFailed = Known(true)
		facts.JobStuck = Unknown[bool]()
		assertProjection(t, Project(facts), projectionWant{
			code:      CodeReviewFailure,
			reason:    reasonReviewFailure,
			priority:  90,
			attention: []AttentionReason{ReasonFailed, ReasonUnknown},
			since:     testNow,
		})
	})

	t.Run("known stuck flag adds the bonus beside unknown facts", func(t *testing.T) {
		facts := baseFacts()
		facts.LatestJobFailed = Known(true)
		facts.JobStuck = Known(true)
		facts.OpenAction = Unknown[bool]()
		assertProjection(t, Project(facts), projectionWant{
			code:      CodeReviewFailure,
			reason:    reasonReviewFailure,
			priority:  100,
			attention: []AttentionReason{ReasonJobStuck, ReasonFailed, ReasonUnknown},
			since:     testNow,
		})
	})
}

func TestProjectAllAttentionReasons(t *testing.T) {
	facts := baseFacts()
	facts.State = Known("ineligible")
	facts.IneligibleBlocking = Known(true)
	facts.CollectionState = Known("collecting")
	facts.PolicyReason = Known("canary")
	facts.Stale = Known(true)
	facts.JobStuck = Known(true)
	facts.ProgressStuck = Known(true)
	facts.ActionStuck = Known(true)
	facts.LatestJobFailed = Known(true)
	facts.OpenAction = Known(true)
	facts.PlanNeedsConfirm = Unknown[bool]()

	got := Project(facts)
	assertProjection(t, got, projectionWant{
		code:     CodeReviewFailure,
		reason:   reasonReviewFailure,
		priority: 100,
		attention: []AttentionReason{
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
		},
		since: testNow,
	})
}

func TestProjectNextActionSince(t *testing.T) {
	stateSince := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	jobUpdated := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	lastSeen := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	zone := time.FixedZone("UTC+2", 2*60*60)
	stateSinceInZone := time.Date(2026, 11, 20, 10, 0, 0, 0, zone)

	tests := []struct {
		name   string
		mutate func(*Facts)
		want   time.Time
	}{
		{
			name: "state since wins",
			mutate: func(f *Facts) {
				f.StateSince = stateSince
				f.OldestJobUpdatedAt = jobUpdated
				f.LastSeenAt = lastSeen
			},
			want: stateSince,
		},
		{
			name: "state since wins even when later than the job",
			mutate: func(f *Facts) {
				f.StateSince = lastSeen
				f.OldestJobUpdatedAt = jobUpdated
				f.LastSeenAt = stateSince
			},
			want: lastSeen,
		},
		{
			name: "oldest job fallback",
			mutate: func(f *Facts) {
				f.OldestJobUpdatedAt = jobUpdated
				f.LastSeenAt = lastSeen
			},
			want: jobUpdated,
		},
		{
			name: "last seen fallback",
			mutate: func(f *Facts) {
				f.LastSeenAt = lastSeen
			},
			want: lastSeen,
		},
		{
			name: "now fallback",
			mutate: func(f *Facts) {
				f.Now = testNow
			},
			want: testNow,
		},
		{
			name: "zero now stays zero",
			mutate: func(f *Facts) {
				f.Now = time.Time{}
			},
			want: time.Time{},
		},
		{
			name: "non-UTC input is normalized",
			mutate: func(f *Facts) {
				f.StateSince = stateSinceInZone
			},
			want: stateSinceInZone.UTC(),
		},
		{
			name: "an action also uses the fallback chain",
			mutate: func(f *Facts) {
				f.State = Known("failed")
				f.LatestJobFailed = Known(true)
				f.StateSince = stateSince
			},
			want: stateSince,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := baseFacts()
			tc.mutate(&facts)
			got := Project(facts)
			if !got.NextActionSince.Equal(tc.want) {
				t.Fatalf("nextActionSince = %s, want %s", got.NextActionSince, tc.want)
			}
			if !got.NextActionSince.IsZero() && got.NextActionSince.Location() != time.UTC {
				t.Fatalf("nextActionSince location = %s, want UTC", got.NextActionSince.Location())
			}
		})
	}
}

func TestProjectDeterminism(t *testing.T) {
	facts := baseFacts()
	facts.State = Known("ineligible")
	facts.StateReason = "entry-1: missing capability"
	facts.PlanNeedsConfirm = Known(true)
	facts.CollectionState = Known("collecting")
	facts.IneligibleBlocking = Known(true)
	facts.PolicyReason = Known("retry-exhausted")
	facts.Liveness = Known("silent")
	facts.Stale = Known(true)
	facts.JobStuck = Known(true)
	facts.LatestJobFailed = Known(true)
	facts.ActiveJob = Known(true)
	facts.OpenAction = Known(true)
	facts.StateSince = time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	facts.OldestJobUpdatedAt = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	facts.LastSeenAt = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

	want := Project(facts)
	for i := 0; i < 100; i++ {
		got := Project(facts)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("call %d = %+v, want %+v", i, got, want)
		}
	}

	before := facts
	_ = Project(facts)
	if !reflect.DeepEqual(facts, before) {
		t.Fatal("Project mutated its input facts")
	}
}

func TestAttentionSet(t *testing.T) {
	var set attentionSet
	set.add(ReasonFailed)
	set.add(ReasonFailed)
	set.add(ReasonStale)
	set.add(ReasonJobStuck)
	got := set.list()
	want := []AttentionReason{ReasonStale, ReasonJobStuck, ReasonFailed}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attention list = %v, want %v", got, want)
	}

	var empty attentionSet
	if got := empty.list(); got == nil || len(got) != 0 {
		t.Fatalf("empty attention list = %v, want empty non-nil", got)
	}
}
