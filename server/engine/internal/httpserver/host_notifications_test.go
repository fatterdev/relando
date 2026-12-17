package httpserver

import (
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/nextaction"
	"github.com/fatterdev/relando/server/engine/internal/notification"
)

// TestAttentionKindsMapping pins the O7 attention-to-kind mapping (spec §10.1).
// collecting/ineligible/openAction/unknown are not notification kinds; policy is
// an alert only for retry-exhausted; agent.silent is silent, never `never`.
func TestAttentionKindsMapping(t *testing.T) {
	cases := []struct {
		name      string
		attention []nextaction.AttentionReason
		policy    string
		liveness  string
		prevState string
		state     string
		want      []string
	}{
		{
			name: "stale and job stuck map one to one",
			attention: []nextaction.AttentionReason{
				nextaction.ReasonStale, nextaction.ReasonJobStuck,
			},
			liveness: "polling-only",
			state:    "queued",
			want:     []string{"host.stale", "host.job-stuck"},
		},
		{
			name: "progress stuck and action stuck map one to one",
			attention: []nextaction.AttentionReason{
				nextaction.ReasonProgressStuck, nextaction.ReasonActionStuck,
			},
			liveness: "live",
			state:    "installing",
			want:     []string{"host.progress-stuck", "host.action-stuck"},
		},
		{
			name:      "failed maps to host.failed",
			attention: []nextaction.AttentionReason{nextaction.ReasonFailed},
			liveness:  "live",
			state:     "failed",
			want:      []string{"host.failed"},
		},
		{
			name:      "retry-exhausted policy maps",
			attention: []nextaction.AttentionReason{nextaction.ReasonPolicy},
			policy:    "retry-exhausted",
			liveness:  "live",
			state:     "ineligible",
			want:      []string{"host.retry-exhausted"},
		},
		{
			name:      "canary policy does not notify",
			attention: []nextaction.AttentionReason{nextaction.ReasonPolicy},
			policy:    "canary",
			liveness:  "live",
			state:     "ineligible",
			want:      []string{},
		},
		{
			name:      "backoff policy does not notify",
			attention: []nextaction.AttentionReason{nextaction.ReasonPolicy},
			policy:    "backoff",
			liveness:  "live",
			state:     "ineligible",
			want:      []string{},
		},
		{
			name:     "silent liveness maps agent.silent",
			liveness: "silent",
			state:    "partial",
			want:     []string{"agent.silent"},
		},
		{
			name:     "never liveness does not notify",
			liveness: "never",
			state:    "missing",
			want:     []string{},
		},
		{
			name:      "satisfied to non-satisfied is a regression",
			prevState: "satisfied",
			liveness:  "live",
			state:     "partial",
			want:      []string{"host.regressed"},
		},
		{
			name:      "non-satisfied to non-satisfied is not a regression",
			prevState: "partial",
			liveness:  "live",
			state:     "failed",
			want:      []string{},
		},
		{
			name:      "first observation has no regression",
			prevState: "",
			liveness:  "live",
			state:     "partial",
			want:      []string{},
		},
		{
			name: "collecting ineligible openAction and unknown never notify",
			attention: []nextaction.AttentionReason{
				nextaction.ReasonCollecting, nextaction.ReasonIneligible,
				nextaction.ReasonOpenAction, nextaction.ReasonUnknown,
			},
			liveness: "live",
			state:    "collecting",
			want:     []string{},
		},
		{
			name: "kind order is the spec order",
			attention: []nextaction.AttentionReason{
				nextaction.ReasonActionStuck, nextaction.ReasonFailed,
				nextaction.ReasonProgressStuck, nextaction.ReasonJobStuck,
				nextaction.ReasonStale, nextaction.ReasonPolicy,
			},
			policy:    "retry-exhausted",
			liveness:  "silent",
			prevState: "satisfied",
			state:     "failed",
			want: []string{
				"host.failed", "host.stale", "host.job-stuck",
				"host.progress-stuck", "host.action-stuck", "host.regressed",
				"host.retry-exhausted", "agent.silent",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := attentionKinds(tc.attention, tc.policy, tc.liveness, tc.prevState, tc.state)
			if len(got) == 0 {
				got = []string{}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("attentionKinds = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewlyAttentive(t *testing.T) {
	cases := []struct {
		name     string
		current  []string
		previous []string
		want     []string
	}{
		{
			name:    "first observation notifies current conditions",
			current: []string{"host.failed", "host.stale"},
			want:    []string{"host.failed", "host.stale"},
		},
		{
			name:     "steady set writes nothing",
			current:  []string{"host.failed", "host.stale"},
			previous: []string{"host.failed", "host.stale"},
			want:     nil,
		},
		{
			name:     "only the new kind is a transition",
			current:  []string{"host.failed", "host.stale"},
			previous: []string{"host.stale"},
			want:     []string{"host.failed"},
		},
		{
			name:     "clearing suppresses the notification",
			current:  []string{},
			previous: []string{"host.stale"},
			want:     nil,
		},
		{
			name:     "recurrence after clear is new again",
			current:  []string{"host.stale"},
			previous: []string{},
			want:     []string{"host.stale"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := newlyAttentive(tc.current, tc.previous); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("newlyAttentive = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSameAttentionSet(t *testing.T) {
	if !sameAttentionSet([]string{"host.stale", "host.failed"}, []string{"host.failed", "host.stale"}) {
		t.Fatal("set comparison must ignore order")
	}
	if sameAttentionSet([]string{"host.stale"}, []string{"host.stale", "host.failed"}) {
		t.Fatal("different sizes must not compare equal")
	}
	if sameAttentionSet([]string{"host.stale"}, []string{"host.failed"}) {
		t.Fatal("different kinds must not compare equal")
	}
	if !sameAttentionSet(nil, []string{}) {
		t.Fatal("empty sets must compare equal")
	}
}

func TestNotificationSubjectKind(t *testing.T) {
	if got := notificationSubjectKind(notification.KindAgentSilent); got != notification.SubjectAgent {
		t.Fatalf("agent.silent subject = %q, want agent", got)
	}
	for _, kind := range []notification.Kind{
		notification.KindHostFailed, notification.KindHostStale,
		notification.KindHostJobStuck, notification.KindHostProgressStuck,
		notification.KindHostActionStuck, notification.KindHostRegressed,
		notification.KindHostRetryExhausted,
	} {
		if got := notificationSubjectKind(kind); got != notification.SubjectHost {
			t.Fatalf("%s subject = %q, want host", kind, got)
		}
	}
}

func TestStaleAndJobStuckAt(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	fresh := now.Add(-time.Minute)
	if !staleAt(&old, now, time.Hour) {
		t.Fatal("old report must be stale")
	}
	if staleAt(&fresh, now, time.Hour) {
		t.Fatal("fresh report must not be stale")
	}
	if staleAt(nil, now, time.Hour) {
		t.Fatal("a host with no report is not stale (liveness owns that case)")
	}
	if !jobStuckAt(old, now, time.Hour) {
		t.Fatal("old active job must be stuck")
	}
	if jobStuckAt(fresh, now, time.Hour) {
		t.Fatal("fresh active job must not be stuck")
	}
	if jobStuckAt(time.Time{}, now, time.Hour) {
		t.Fatal("no active job is not stuck")
	}
}

func TestNotificationQueryParsing(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "0": false, "false": false, "1": true, "true": true, "TRUE": true} {
		got, err := parseNotificationUnacked(raw)
		if err != nil || got != want {
			t.Fatalf("parseNotificationUnacked(%q) = %v/%v, want %v", raw, got, err, want)
		}
	}
	if _, err := parseNotificationUnacked("yes"); err == nil {
		t.Fatal("an unrecognized unacked filter must fail closed")
	}
	for raw, want := range map[string]int{"": 50, "1": 1, "200": 200} {
		r := httptest.NewRequest("GET", "/api/rm/v1/notifications?limit="+raw, nil)
		got, err := notificationListLimit(r)
		if err != nil || got != want {
			t.Fatalf("notificationListLimit(%q) = %d/%v, want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{"0", "201", "-1", "abc"} {
		r := httptest.NewRequest("GET", "/api/rm/v1/notifications?limit="+raw, nil)
		if _, err := notificationListLimit(r); err == nil {
			t.Fatalf("limit %q must be rejected", raw)
		}
	}
}
