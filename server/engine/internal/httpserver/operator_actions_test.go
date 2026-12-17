package httpserver

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

func TestClassifyBatchHost(t *testing.T) {
	gated := matcher.PlanResult{PlanDigest: "sha256:plan", PlanNeedsConfirm: true, Steps: []matcher.Entry{{ID: "e1"}}}
	open := matcher.PlanResult{PlanDigest: "sha256:open", Steps: []matcher.Entry{{ID: "e2"}}}
	empty := matcher.PlanResult{}
	openIntent := []store.OperatorAction{{
		ActionID: uuid.New(), Kind: intent.KindPlanConfirm, Status: intent.StatusAcknowledged,
	}}

	cases := []struct {
		name      string
		plan      matcher.PlanResult
		confirmed string
		expected  string
		open      []store.OperatorAction
		want      intent.SkipReason
	}{
		{"confirmable", gated, "", "sha256:plan", nil, ""},
		{"no plan", empty, "", "", nil, intent.SkipNoPlan},
		{"not gated", open, "", "", nil, intent.SkipNotGated},
		{"already confirmed", gated, "sha256:plan", "", nil, intent.SkipAlreadyConfirmed},
		{"plan changed", gated, "", "sha256:stale", nil, intent.SkipPlanChanged},
		{"open intent conflict", gated, "", "", openIntent, intent.SkipConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			skip := classifyBatchHost("h1", tc.plan, "rel1", tc.confirmed, tc.expected, tc.open)
			if tc.want == "" {
				if skip != nil {
					t.Fatalf("skip = %+v, want confirmable", skip)
				}
				return
			}
			if skip == nil || skip.Reason != string(tc.want) {
				t.Fatalf("skip = %+v, want %q", skip, tc.want)
			}
		})
	}
}

func TestSummarizeOpenActions(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	fresh := now.Add(-time.Minute)
	oldAck := now.Add(-25 * time.Hour)
	actions := []store.OperatorAction{
		{ActionID: uuid.New(), Kind: intent.KindPlanConfirm, Status: intent.StatusAcknowledged, RequestedAt: old, AckAt: &oldAck},
		{ActionID: uuid.New(), Kind: intent.KindJobCancel, Status: intent.StatusOpen, RequestedAt: fresh},
	}
	kind, status, age, stuck := summarizeOpenActions(actions, now, 30*time.Minute, 24*time.Hour)
	if kind != string(intent.KindPlanConfirm) || status != string(intent.StatusAcknowledged) || age != 2*60*60 || !stuck {
		t.Fatalf("summary = %q %q %d %v", kind, status, age, stuck)
	}
	kind, status, age, stuck = summarizeOpenActions(nil, now, 30*time.Minute, 24*time.Hour)
	if kind != "" || status != "" || age != 0 || stuck {
		t.Fatalf("empty summary = %q %q %d %v", kind, status, age, stuck)
	}
}

func TestStoredBatchResponse(t *testing.T) {
	receipt := store.OperatorAction{
		SubjectID: "batch-1",
		ResultDoc: json.RawMessage(`{"batchId":"batch-1","confirmedHosts":["h1"],"jobsQueued":2,"skipped":[{"hostId":"h2","reason":"not-gated"}]}`),
	}
	out := storedBatchResponse(receipt)
	if !out.IdempotentReplay || out.BatchID != "batch-1" || len(out.ConfirmedHosts) != 1 || out.JobsQueued != 2 {
		t.Fatalf("stored response = %+v", out)
	}
	truncated := storedBatchResponse(store.OperatorAction{
		SubjectID: "batch-2",
		ResultDoc: json.RawMessage(`{"truncated":true,"originalBytes":9000}`),
	})
	if !truncated.Truncated || truncated.BatchID != "batch-2" || len(truncated.ConfirmedHosts) != 0 {
		t.Fatalf("truncated response = %+v", truncated)
	}
}

func TestDedupeHostIDsAndExpectedDigests(t *testing.T) {
	got := dedupeHostIDs([]string{" h2 ", "h1", "h2", "", "h1"})
	if len(got) != 2 || got[0] != "h2" || got[1] != "h1" {
		t.Fatalf("dedupe = %v", got)
	}
	expected := normalizeExpectedDigests(map[string]string{" h1 ": " sha256:a ", "": "x", "h2": ""})
	if len(expected) != 1 || expected["h1"] != "sha256:a" {
		t.Fatalf("expected = %v", expected)
	}
}
