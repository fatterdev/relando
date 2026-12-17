package intent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestTransitions pins every from/to pair. Only the two documented states may
// transition, and only to the documented targets; terminal states never move.
func TestTransitions(t *testing.T) {
	allowed := map[Status]map[Status]bool{
		StatusOpen: {
			StatusAcknowledged: true, StatusFailed: true,
			StatusExpired: true, StatusCancelled: true,
		},
		StatusAcknowledged: {
			StatusCompleted: true, StatusFailed: true,
			StatusExpired: true, StatusCancelled: true,
		},
	}
	for _, from := range Statuses {
		for _, to := range Statuses {
			err := TransitionAllowed(from, to)
			want := allowed[from][to]
			if want && err != nil {
				t.Fatalf("%s -> %s: unexpected error %v", from, to, err)
			}
			if !want && err == nil {
				t.Fatalf("%s -> %s: transition allowed, want rejected", from, to)
			}
		}
	}
	if err := TransitionAllowed("bogus", StatusOpen); err == nil {
		t.Fatal("unknown status must be rejected")
	}
}

func TestAckAndImmediateCompletion(t *testing.T) {
	cases := []struct {
		kind    Kind
		outcome Outcome
		now     bool
	}{
		{KindPlanConfirm, OutcomeQueued, false},
		{KindJobCancel, OutcomeCancelled, true},
		{KindJobRetry, OutcomeQueued, false},
		{KindOpsDispatch, OutcomeQueued, false},
		{KindHostOverride, OutcomeStored, true},
	}
	for _, tc := range cases {
		if got := AckOutcome(tc.kind); got != tc.outcome {
			t.Fatalf("%s ack outcome = %q, want %q", tc.kind, got, tc.outcome)
		}
		if got := ImmediateCompletion(tc.kind); got != tc.now {
			t.Fatalf("%s immediate completion = %v, want %v", tc.kind, got, tc.now)
		}
	}
}

func TestKindsAndSkipReasonsAreClosed(t *testing.T) {
	for _, kind := range []string{"plan.confirm", "job.cancel", "job.retry", "ops.dispatch", "host.override"} {
		if k, err := ParseKind(kind); err != nil || string(k) != kind {
			t.Fatalf("kind %q: %v %q", kind, err, k)
		}
	}
	if _, err := ParseKind("plan.approve"); err == nil {
		t.Fatal("unknown kind must be rejected (fail-closed)")
	}
	want := []string{"host-not-found", "no-plan", "not-gated", "already-confirmed", "plan-changed", "digest-missing", "conflict"}
	if len(SkipReasons) != len(want) {
		t.Fatalf("skip reasons = %v", SkipReasons)
	}
	for i, reason := range want {
		if string(SkipReasons[i]) != reason {
			t.Fatalf("skip reason %d = %q, want %q", i, SkipReasons[i], reason)
		}
	}
	for _, reason := range SkipReasons {
		if !reason.Valid() {
			t.Fatalf("skip reason %q is not valid", reason)
		}
	}
	if SkipReason("error").Valid() {
		t.Fatal("unknown skip reason must be invalid")
	}
}

func TestCompletionOutcome(t *testing.T) {
	cases := []struct {
		states []string
		want   Outcome
		ok     bool
	}{
		{[]string{"succeeded"}, OutcomeSucceeded, true},
		{[]string{"failed"}, OutcomeFailed, true},
		{[]string{"cancelled"}, OutcomeCancelled, true},
		{[]string{"succeeded", "failed"}, OutcomeSucceeded, true},
		{[]string{"failed", "cancelled"}, OutcomeFailed, true},
		{[]string{"cancelled", "cancelled"}, OutcomeCancelled, true},
		{[]string{"queued"}, "", false},
		{[]string{"installing"}, "", false},
		{[]string{"succeeded", "installing"}, "", false},
		{[]string{}, OutcomeFailed, true},
	}
	for _, tc := range cases {
		got, ok := CompletionOutcome(tc.states)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("CompletionOutcome(%v) = (%q, %v), want (%q, %v)", tc.states, got, ok, tc.want, tc.ok)
		}
	}
}

func TestExpiry(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	exp := ExpiresAt(now, DefaultTTL)
	if !exp.Equal(now.Add(24 * time.Hour)) {
		t.Fatalf("default expiry = %v", exp)
	}
	if !IsExpired(StatusOpen, &exp, exp) {
		t.Fatal("expiry boundary must be expired")
	}
	if IsExpired(StatusOpen, &exp, exp.Add(-time.Second)) {
		t.Fatal("future expiry must not be expired")
	}
	if IsExpired(StatusCompleted, &exp, exp.Add(time.Hour)) {
		t.Fatal("terminal intent must not expire")
	}
	if IsExpired(StatusOpen, nil, exp.Add(time.Hour)) {
		t.Fatal("nil expiry never expires (host.override A10)")
	}
	if !CanExpire(StatusOpen) || !CanExpire(StatusAcknowledged) {
		t.Fatal("open/acknowledged must be expirable")
	}
	for _, status := range []Status{StatusCompleted, StatusFailed, StatusExpired, StatusCancelled} {
		if CanExpire(status) {
			t.Fatalf("%s must not be expirable", status)
		}
	}
}

func TestStuck(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	openAfter := 30 * time.Minute
	ackAfter := 24 * time.Hour
	old := now.Add(-31 * time.Minute)
	fresh := now.Add(-29 * time.Minute)
	ackedOld := now.Add(-25 * time.Hour)
	ackedFresh := now.Add(-23 * time.Hour)

	if !Stuck(StatusOpen, old, nil, now, openAfter, ackAfter) {
		t.Fatal("old open intent must be stuck")
	}
	if Stuck(StatusOpen, fresh, nil, now, openAfter, ackAfter) {
		t.Fatal("fresh open intent must not be stuck")
	}
	if !Stuck(StatusAcknowledged, old, &ackedOld, now, openAfter, ackAfter) {
		t.Fatal("old acknowledged intent must be stuck")
	}
	if Stuck(StatusAcknowledged, old, &ackedFresh, now, openAfter, ackAfter) {
		t.Fatal("freshly acknowledged intent must not be stuck")
	}
	if Stuck(StatusCompleted, old, &ackedOld, now, openAfter, ackAfter) {
		t.Fatal("terminal intent must never be stuck")
	}
	// No ack timestamp falls back to requestedAt (fail-closed).
	if !Stuck(StatusAcknowledged, ackedOld, nil, now, openAfter, ackAfter) {
		t.Fatal("acknowledged without ackAt must use requestedAt")
	}
	if Stuck(StatusOpen, old, nil, now, 0, 0) {
		t.Fatal("disabled thresholds must disable stuck")
	}
	if got := OpenActionAgeSeconds(old, now); got != 31*60 {
		t.Fatalf("age = %d", got)
	}
	if got := OpenActionAgeSeconds(now.Add(time.Minute), now); got != 0 {
		t.Fatalf("negative age must clamp to zero, got %d", got)
	}
}

func TestPlanConfirmRequestHash(t *testing.T) {
	expected := map[string]string{"h1": "sha256:a", "h2": "sha256:b"}
	base := PlanConfirmRequestHash("alice", []string{"h2", "h1"}, expected, false)
	same := PlanConfirmRequestHash("alice", []string{"h1", "h2", "h1"}, expected, false)
	if base != same {
		t.Fatalf("order/duplicates changed the hash: %s vs %s", base, same)
	}
	if !strings.HasPrefix(base, "sha256:") || len(base) != len("sha256:")+64 {
		t.Fatalf("hash shape = %q", base)
	}
	if other := PlanConfirmRequestHash("bob", []string{"h1", "h2"}, expected, false); other == base {
		t.Fatal("actor must be part of the hash")
	}
	if other := PlanConfirmRequestHash("alice", []string{"h1", "h2"}, expected, true); other == base {
		t.Fatal("dryRun must be part of the hash")
	}
	changed := map[string]string{"h1": "sha256:a", "h2": "sha256:c"}
	if other := PlanConfirmRequestHash("alice", []string{"h1", "h2"}, changed, false); other == base {
		t.Fatal("expected digest must be part of the hash")
	}
}

func TestBuildDocRedactsAndCaps(t *testing.T) {
	doc, truncated, err := BuildDoc(map[string]any{
		"hostId":      "h1",
		"password":    "hunter2",
		"api_key":     "k",
		"nested":      map[string]any{"Authorization": "Bearer abc.def", "note": "rmk_secretkey"},
		"observation": "not stored",
	})
	if err != nil || truncated {
		t.Fatalf("build doc: truncated=%v err=%v", truncated, err)
	}
	text := string(doc)
	for _, forbidden := range []string{"hunter2", "Bearer abc", "rmk_secretkey"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("doc leaked %q: %s", forbidden, text)
		}
	}
	if !strings.Contains(text, `"hostId":"h1"`) || !strings.Contains(text, `"[redacted]"`) {
		t.Fatalf("doc = %s", text)
	}

	big := strings.Repeat("x", MaxDocBytes+100)
	capped, truncated, err := BuildDoc(map[string]any{"value": big})
	if err != nil || !truncated {
		t.Fatalf("cap: truncated=%v err=%v", truncated, err)
	}
	if len(capped) > MaxDocBytes {
		t.Fatalf("capped doc is %d bytes", len(capped))
	}
	var marker map[string]any
	if err := json.Unmarshal(capped, &marker); err != nil || marker["truncated"] != true {
		t.Fatalf("cap marker = %s (%v)", capped, err)
	}

	invalid, truncated := CapAndRedact(json.RawMessage(`{not json`))
	if !truncated || !strings.Contains(string(invalid), `"invalid":true`) {
		t.Fatalf("invalid doc = %s truncated=%v", invalid, truncated)
	}
	if raw, truncated := CapAndRedact(nil); raw != nil || truncated {
		t.Fatalf("nil doc = %s %v", raw, truncated)
	}
}
