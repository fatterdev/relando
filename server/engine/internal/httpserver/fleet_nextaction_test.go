package httpserver

// O2.1: the per-host fact mapping and the nextaction-v1 projection. The pure
// package has its own golden table; these tests pin the mapping from the Fleet
// read model (state, plan, collection, policy, liveness, jobs, intents) to the
// facts, including the qualified LatestJobFailed and IneligibleBlocking rules.

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/nextaction"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

var nextActionTestNow = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

func baseNextActionInput() nextActionInput {
	return nextActionInput{
		state: "partial",
		plan: matcher.PlanResult{
			Steps: []matcher.Entry{{ID: "e1", Rev: 1}},
		},
		collection: supply.CollectionState{State: supply.CollectionReady},
		liveness:   "live",
		now:        nextActionTestNow,
	}
}

func assertNextAction(t *testing.T, got nextaction.Projection, code nextaction.Code, priority int, attention []nextaction.AttentionReason) {
	t.Helper()
	if got.Code != code {
		t.Errorf("code = %q, want %q (reason %q)", got.Code, code, got.Reason)
	}
	if got.Priority != priority {
		t.Errorf("priority = %d, want %d", got.Priority, priority)
	}
	if len(attention) == 0 {
		if len(got.AttentionReasons) != 0 {
			t.Errorf("attention = %v, want empty", got.AttentionReasons)
		}
		return
	}
	if !reflect.DeepEqual(got.AttentionReasons, attention) {
		t.Errorf("attention = %v, want %v", got.AttentionReasons, attention)
	}
}

func TestProjectNextActionMapping(t *testing.T) {
	confirmedPlan := func() matcher.PlanResult {
		return matcher.PlanResult{
			Steps:            []matcher.Entry{{ID: "e1", Rev: 1}},
			PlanDigest:       "sha256:plan",
			PlanNeedsConfirm: true,
		}
	}
	failedJob := store.TerminalJobSummary{EntryID: "e1", State: "failed", ErrorMessage: "boom"}

	cases := []struct {
		name      string
		mutate    func(*nextActionInput)
		code      nextaction.Code
		priority  int
		attention []nextaction.AttentionReason
		reason    string
	}{
		{
			name: "quiet host has no action",
			code: nextaction.CodeNone,
		},
		{
			name: "plan needs confirmation",
			mutate: func(in *nextActionInput) {
				in.plan = confirmedPlan()
			},
			code: nextaction.CodeConfirmPlan, priority: 70,
			reason: "plan requires operator confirmation",
		},
		{
			name: "a stale confirmed digest does not confirm the new plan",
			mutate: func(in *nextActionInput) {
				in.plan = confirmedPlan()
				in.confirmedDigest = "sha256:old-plan"
			},
			code: nextaction.CodeConfirmPlan, priority: 70,
			reason: "plan requires operator confirmation",
		},
		{
			name: "confirmed plan with steps waits for the agent",
			mutate: func(in *nextActionInput) {
				in.plan = confirmedPlan()
				in.confirmedDigest = "sha256:plan"
			},
			code: nextaction.CodeWaitAgent, priority: 20,
			reason: "plan confirmed; waiting for the agent",
		},
		{
			name: "latest failed job still in the plan",
			mutate: func(in *nextActionInput) {
				in.terminal, in.hasTerminal = failedJob, true
			},
			code: nextaction.CodeReviewFailure, priority: 90,
			attention: []nextaction.AttentionReason{nextaction.ReasonFailed},
			reason:    "latest job failed; review the failure",
		},
		{
			name: "failed job for an entry no longer in the plan is not a failure",
			mutate: func(in *nextActionInput) {
				in.terminal = store.TerminalJobSummary{EntryID: "gone", State: "failed"}
				in.hasTerminal = true
			},
			code: nextaction.CodeNone,
		},
		{
			name: "stuck bonus caps at 100",
			mutate: func(in *nextActionInput) {
				in.terminal, in.hasTerminal = failedJob, true
				in.jobStuck = true
				in.progressStuck = true
			},
			code: nextaction.CodeReviewFailure, priority: 100,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonJobStuck, nextaction.ReasonProgressStuck, nextaction.ReasonFailed,
			},
		},
		{
			name: "stale host",
			mutate: func(in *nextActionInput) {
				in.stale = true
			},
			code: nextaction.CodeInvestigateStale, priority: 80,
			attention: []nextaction.AttentionReason{nextaction.ReasonStale},
			reason:    "host is stale; investigate the host",
		},
		{
			name: "silent agent liveness",
			mutate: func(in *nextActionInput) {
				in.liveness = "silent"
			},
			code: nextaction.CodeInvestigateStale, priority: 80,
			reason: "agent liveness is silent; investigate the host",
		},
		{
			name: "agent never reported",
			mutate: func(in *nextActionInput) {
				in.liveness = "never"
			},
			code: nextaction.CodeInvestigateStale, priority: 80,
			reason: "agent has never reported; investigate the host",
		},
		{
			name: "collecting inputs",
			mutate: func(in *nextActionInput) {
				in.state = "collecting"
				in.collection = supply.CollectionState{State: supply.CollectionCollecting}
			},
			code: nextaction.CodeCollectInputs, priority: 60,
			attention: []nextaction.AttentionReason{nextaction.ReasonCollecting},
		},
		{
			name: "a collecting entry's ineligible note is never ineligible attention",
			mutate: func(in *nextActionInput) {
				in.state = "collecting"
				in.collection = supply.CollectionState{
					State:   supply.CollectionCollecting,
					Entries: []supply.CollectionEntry{{EntryID: "e1", Status: supply.CollectionCollecting}},
				}
				in.plan = matcher.PlanResult{Ineligible: []matcher.Ineligible{
					{EntryID: "e1", Reason: "unknown dimension db.engine.version"},
				}}
				in.campaign = []string{"e1"}
			},
			code: nextaction.CodeCollectInputs, priority: 60,
			attention: []nextaction.AttentionReason{nextaction.ReasonCollecting},
		},
		{
			name: "blocking ineligible campaign entry",
			mutate: func(in *nextActionInput) {
				in.state = "ineligible"
				in.plan = matcher.PlanResult{Ineligible: []matcher.Ineligible{
					{EntryID: "e1", Reason: "requires not satisfied"},
				}}
				in.campaign = []string{"e1"}
			},
			code: nextaction.CodeFixEligibility, priority: 50,
			attention: []nextaction.AttentionReason{nextaction.ReasonIneligible},
		},
		{
			name: "plan-level ineligible reason is blocking",
			mutate: func(in *nextActionInput) {
				in.state = "ineligible"
				in.plan = matcher.PlanResult{Ineligible: []matcher.Ineligible{
					{Reason: "release requirement predicate not satisfied"},
				}}
			},
			code: nextaction.CodeFixEligibility, priority: 50,
			attention: []nextaction.AttentionReason{nextaction.ReasonIneligible},
		},
		{
			name: "unrelated unknown dimension is informational",
			mutate: func(in *nextActionInput) {
				in.state = "ineligible"
				in.plan = matcher.PlanResult{Ineligible: []matcher.Ineligible{
					{EntryID: "other", Reason: "unknown dimension net.shared"},
				}}
				in.campaign = []string{"e1"}
			},
			code: nextaction.CodeNone,
		},
		{
			name: "release policy is review-policy, not fix-eligibility",
			mutate: func(in *nextActionInput) {
				in.state = "ineligible"
				in.plan = matcher.PlanResult{Ineligible: []matcher.Ineligible{
					{Reason: "release policy: canary"},
				}}
				in.policyReason = "canary"
			},
			code: nextaction.CodeReviewPolicy, priority: 40,
			attention: []nextaction.AttentionReason{nextaction.ReasonPolicy},
			reason:    "release policy limits progress: canary rollout",
		},
		{
			name: "active job waits",
			mutate: func(in *nextActionInput) {
				in.activeJobs = []map[string]any{{"state": "installing"}}
			},
			code: nextaction.CodeWaitAgent, priority: 20,
			reason: "job active; waiting for the agent",
		},
		{
			name: "active job and confirmed plan",
			mutate: func(in *nextActionInput) {
				in.plan = confirmedPlan()
				in.confirmedDigest = "sha256:plan"
				in.activeJobs = []map[string]any{{"state": "queued"}}
			},
			code: nextaction.CodeWaitAgent, priority: 20,
			reason: "job active and plan confirmed; waiting for the agent",
		},
		{
			name: "open operator intent is attention, not a code",
			mutate: func(in *nextActionInput) {
				in.openActions = []store.OperatorAction{{SubjectID: "h1"}}
			},
			code: nextaction.CodeNone,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonOpenAction,
			},
		},
		{
			name: "stuck open intent adds the bonus",
			mutate: func(in *nextActionInput) {
				in.openActions = []store.OperatorAction{{SubjectID: "h1"}}
				in.actionStuck = true
			},
			code: nextaction.CodeNone, priority: 10,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonActionStuck, nextaction.ReasonOpenAction,
			},
		},
		{
			name: "higher priority wins over a lower trigger",
			mutate: func(in *nextActionInput) {
				in.stale = true
				in.plan = confirmedPlan()
				in.collection = supply.CollectionState{State: supply.CollectionCollecting}
			},
			code: nextaction.CodeInvestigateStale, priority: 80,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonStale, nextaction.ReasonCollecting,
			},
		},
		{
			name: "missing collection projection is unknown, never ready",
			mutate: func(in *nextActionInput) {
				in.collection = supply.CollectionState{}
			},
			code: nextaction.CodeNone,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonUnknown,
			},
			reason: "cannot determine the next action; unknown facts: collection",
		},
		{
			name: "unknown liveness is an unknown fact",
			mutate: func(in *nextActionInput) {
				in.liveness = "unknown"
			},
			code: nextaction.CodeNone,
			attention: []nextaction.AttentionReason{
				nextaction.ReasonUnknown,
			},
			reason: "cannot determine the next action; unknown facts: liveness",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseNextActionInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			got := projectNextAction(in)
			assertNextAction(t, got, tc.code, tc.priority, tc.attention)
			if tc.reason != "" && got.Reason != tc.reason {
				t.Errorf("reason = %q, want %q", got.Reason, tc.reason)
			}
			if !got.NextActionSince.Equal(nextActionTestNow) {
				t.Errorf("nextActionSince = %s, want %s", got.NextActionSince, nextActionTestNow)
			}
			if got.NextActionSince.Location() != time.UTC {
				t.Errorf("nextActionSince location = %s, want UTC", got.NextActionSince.Location())
			}
		})
	}
}

// TestNextActionSinceFallback pins the spec §5.4 chain below the O3 stateSince:
// oldest non-terminal job updatedAt, then lastSeenAt, then the request time.
func TestNextActionSinceFallback(t *testing.T) {
	jobAt := nextActionTestNow.Add(-3 * time.Hour)
	lastSeen := nextActionTestNow.Add(-time.Hour)

	in := baseNextActionInput()
	in.activeJobs = []map[string]any{
		{"state": "queued", "updatedAt": nextActionTestNow.Add(-time.Hour)},
		{"state": "installing", "updatedAt": jobAt},
	}
	in.lastSeenAt = &lastSeen
	if got := projectNextAction(in); !got.NextActionSince.Equal(jobAt) {
		t.Fatalf("job fallback = %s, want %s", got.NextActionSince, jobAt)
	}

	in.activeJobs = nil
	if got := projectNextAction(in); !got.NextActionSince.Equal(lastSeen) {
		t.Fatalf("lastSeen fallback = %s, want %s", got.NextActionSince, lastSeen)
	}

	in.lastSeenAt = nil
	if got := projectNextAction(in); !got.NextActionSince.Equal(nextActionTestNow) {
		t.Fatalf("now fallback = %s, want %s", got.NextActionSince, nextActionTestNow)
	}
}

// TestNextActionStateSince pins the O3 hand-off: a matching durable projection
// wins over the job/lastSeen fallback, and an absent projection keeps the chain.
func TestNextActionStateSince(t *testing.T) {
	stateSince := nextActionTestNow.Add(-2 * time.Hour)
	jobAt := nextActionTestNow.Add(-time.Hour)

	in := baseNextActionInput()
	in.activeJobs = []map[string]any{{"state": "queued", "updatedAt": jobAt}}
	in.stateSince = stateSince
	if got := projectNextAction(in); !got.NextActionSince.Equal(stateSince) {
		t.Fatalf("stateSince = %s, want %s", got.NextActionSince, stateSince)
	}

	in.stateSince = time.Time{}
	if got := projectNextAction(in); !got.NextActionSince.Equal(jobAt) {
		t.Fatalf("fallback = %s, want the job %s", got.NextActionSince, jobAt)
	}
}

func TestIneligibleBlocking(t *testing.T) {
	cases := []struct {
		name       string
		plan       matcher.PlanResult
		campaign   []string
		collecting []supply.CollectionEntry
		want       bool
	}{
		{"empty", matcher.PlanResult{}, nil, nil, false},
		{"policy only", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{Reason: "release policy: fleetCap"},
		}}, nil, nil, false},
		{"campaign unknown dimension", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "e1", Reason: "unknown dimension db.engine.version"},
		}}, []string{"e1"}, nil, true},
		{"unrelated unknown dimension", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "other", Reason: "unknown dimension db.engine.version"},
		}}, []string{"e1"}, nil, false},
		{"collecting campaign entry is never ineligible", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "e1", Reason: "unknown dimension db.engine.version"},
		}}, []string{"e1"}, []supply.CollectionEntry{{EntryID: "e1"}}, false},
		{"collecting note does not hide another blocker", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "e1", Reason: "unknown dimension db.engine.version"},
			{EntryID: "e2", Reason: "requires not satisfied"},
		}}, []string{"e1", "e2"}, []supply.CollectionEntry{{EntryID: "e1"}}, true},
		{"unrelated requires", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "other", Reason: "requires not satisfied"},
		}}, []string{"e1"}, nil, true},
		{"plan level", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{Reason: "matcher error: boom"},
		}}, nil, nil, true},
		{"unrecognized reason fails closed", matcher.PlanResult{Ineligible: []matcher.Ineligible{
			{EntryID: "other", Reason: "schema version unsupported"},
		}}, []string{"e1"}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ineligibleBlocking(tc.plan, tc.campaign, tc.collecting); got != tc.want {
				t.Fatalf("ineligibleBlocking = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLatestJobFailedInPlan(t *testing.T) {
	plan := matcher.PlanResult{Steps: []matcher.Entry{{ID: "e1"}, {ID: "e2"}}}
	cases := []struct {
		name string
		term store.TerminalJobSummary
		has  bool
		want bool
	}{
		{"no terminal job", store.TerminalJobSummary{}, false, false},
		{"succeeded", store.TerminalJobSummary{EntryID: "e1", State: "succeeded"}, true, false},
		{"cancelled", store.TerminalJobSummary{EntryID: "e1", State: "cancelled"}, true, false},
		{"failed entry in plan", store.TerminalJobSummary{EntryID: "e2", State: "failed"}, true, true},
		{"failed entry gone", store.TerminalJobSummary{EntryID: "e9", State: "failed"}, true, false},
		{"failed without entry id", store.TerminalJobSummary{State: "failed"}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := latestJobFailedInPlan(tc.term, tc.has, plan); got != tc.want {
				t.Fatalf("latestJobFailedInPlan = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestNextActionFactsAreNeverGuessed pins that an absent collection projection
// is reported as an unknown fact, not silently treated as ready.
func TestNextActionFactsAreNeverGuessed(t *testing.T) {
	in := baseNextActionInput()
	in.collection = supply.CollectionState{}
	got := projectNextAction(in)
	if got.Code != nextaction.CodeNone {
		t.Fatalf("code = %q, want none", got.Code)
	}
	if !strings.Contains(got.Reason, "collection") {
		t.Fatalf("reason = %q, want it to name the unknown collection fact", got.Reason)
	}
	if !reflect.DeepEqual(got.AttentionReasons, []nextaction.AttentionReason{nextaction.ReasonUnknown}) {
		t.Fatalf("attention = %v, want [unknown]", got.AttentionReasons)
	}
}
