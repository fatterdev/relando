package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func collectionSnapshot(t *testing.T, releaseID string, requirements ...supply.CollectionRequirement) store.CollectionSnapshot {
	t.Helper()
	state := supply.CollectionState{Requirements: requirements}
	state.Normalize("it-host", "v1")
	summary, err := json.Marshal(summarizeCollectionRequirements(state.Requirements))
	if err != nil {
		t.Fatal(err)
	}
	return store.CollectionSnapshot{
		Digest:       state.Digest,
		State:        state.State,
		ReleaseID:    releaseID,
		Requirements: summary,
		HasRow:       true,
	}
}

func collectionStateFor(requirements ...supply.CollectionRequirement) supply.CollectionState {
	state := supply.CollectionState{Requirements: requirements}
	state.Normalize("it-host", "v1")
	return state
}

func requirement(parameterID, endpointID, providerRef, reason, detail string, blocks ...string) supply.CollectionRequirement {
	return supply.CollectionRequirement{
		ParameterID: parameterID, EndpointID: endpointID, ProviderRef: providerRef,
		Reason: reason, Detail: detail, Blocks: blocks,
	}
}

// A1/A9: the trigger matrix is deterministic and follows the documented
// precedence. The digest is the detector; the trigger is only a hint.
func TestCollectionTransitionTriggerMatrix(t *testing.T) {
	base := []supply.CollectionRequirement{requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, "")}
	withCounter := append(append([]supply.CollectionRequirement{}, base...),
		requirement("app.config.counter", "", "ext.a@1", supply.CollectionReasonMissing, ""))

	cases := []struct {
		name      string
		prev      store.CollectionSnapshot
		next      supply.CollectionState
		releaseID string
		want      string
	}{
		{
			name: "initial when no row exists",
			prev: store.CollectionSnapshot{},
			next: collectionStateFor(base...),
			want: "initial",
		},
		{
			name:      "release wins over every requirement change",
			prev:      collectionSnapshot(t, "release-a", base...),
			next:      collectionStateFor(requirement("db.engine.version", "ep1", "ext.b@1", supply.CollectionReasonStale, "")),
			releaseID: "release-b",
			want:      "release",
		},
		{
			name: "provider change on the same requirement id",
			prev: collectionSnapshot(t, "release-a", base...),
			next: collectionStateFor(requirement("db.engine.version", "ep1", "ext.b@1", supply.CollectionReasonMissing, "")),
			want: "provider",
		},
		{
			name: "new requirement ids with none removed is a plan change",
			prev: collectionSnapshot(t, "release-a", base...),
			next: collectionStateFor(
				requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, ""),
				requirement("app.config.counter", "", "ext.a@1", supply.CollectionReasonMissing, ""),
			),
			want: "plan",
		},
		{
			name: "removed requirement is an observation change",
			prev: collectionSnapshot(t, "release-a", withCounter...),
			next: collectionStateFor(base...),
			want: "observation",
		},
		{
			name: "reason-only change is an observation change",
			prev: collectionSnapshot(t, "release-a", base...),
			next: collectionStateFor(requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonStale, "")),
			want: "observation",
		},
		{
			name: "collecting to ready is an observation change",
			prev: collectionSnapshot(t, "release-a", base...),
			next: collectionStateFor(),
			want: "observation",
		},
		{
			name: "blocks change with no requirement change is a plan change",
			prev: collectionSnapshot(t, "release-a", requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, "", "entry-a")),
			next: collectionStateFor(requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, "", "entry-a", "entry-b")),
			want: "plan",
		},
		{
			name: "detail-only change is not a transition (digest unchanged)",
			prev: collectionSnapshot(t, "release-a", base...),
			next: collectionStateFor(requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, "probe-failed")),
			want: "",
		},
		{
			name:      "release-only change with an identical digest is not a transition",
			prev:      collectionSnapshot(t, "release-a", base...),
			next:      collectionStateFor(base...),
			releaseID: "release-b",
			want:      "",
		},
		{
			name: "digest fallback is reachable only with a capped previous summary",
			prev: func() store.CollectionSnapshot {
				prev := collectionSnapshot(t, "release-a", base...)
				prev.Digest = "sha256:capped-summary"
				return prev
			}(),
			next: collectionStateFor(base...),
			want: "digest",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			releaseID := tc.releaseID
			if releaseID == "" {
				releaseID = "release-a"
			}
			if got := collectionTransitionTrigger(tc.prev, tc.next, releaseID); got != tc.want {
				t.Fatalf("trigger = %q, want %q", got, tc.want)
			}
		})
	}
}

// A6: the payload is capped (20 requirements / 256-char detail / 10 blocks /
// 8 KiB), carries only the allowed requirement fields and omits previousState
// on the first event (there is no previous state).
func TestCollectionTransitionPayloadCaps(t *testing.T) {
	requirements := make([]supply.CollectionRequirement, 0, 25)
	for i := 0; i < 25; i++ {
		blocks := make([]string, 0, 12)
		for b := 0; b < 12; b++ {
			blocks = append(blocks, "entry-with-a-long-id-"+strings.Repeat("x", 20))
		}
		requirements = append(requirements, requirement(
			"parameter."+strings.Repeat("p", 30)+string(rune('a'+i)),
			"endpoint-"+strings.Repeat("e", 20),
			"ext.provider@1",
			supply.CollectionReasonError,
			strings.Repeat("detail-", 100),
			blocks...,
		))
	}
	next := collectionStateFor(requirements...)
	prev := store.CollectionSnapshot{HasRow: true, State: supply.CollectionCollecting, Digest: "sha256:old", ReleaseID: "r1"}

	raw, summary, err := buildCollectionTransitionPayload(prev, next, "r1", "initial")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > collectionPayloadBytesCap {
		t.Fatalf("payload = %d bytes, want <= %d", len(raw), collectionPayloadBytesCap)
	}
	var payload collectionTransitionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.RequirementCount != len(requirements) {
		t.Fatalf("requirementCount = %d, want %d", payload.RequirementCount, len(requirements))
	}
	if len(payload.Requirements) > collectionPayloadRequirementCap {
		t.Fatalf("payload requirements = %d, want <= %d", len(payload.Requirements), collectionPayloadRequirementCap)
	}
	if !payload.Truncated {
		t.Fatalf("truncated = false, want true for a capped payload")
	}
	for _, emitted := range payload.Requirements {
		if len(emitted.Detail) > collectionPayloadDetailCap {
			t.Fatalf("detail = %d chars, want <= %d", len(emitted.Detail), collectionPayloadDetailCap)
		}
		if len(emitted.Blocks) > collectionPayloadBlocksCap {
			t.Fatalf("blocks = %d, want <= %d", len(emitted.Blocks), collectionPayloadBlocksCap)
		}
	}

	// The persisted summary is exactly the emitted array.
	var persisted []collectionRequirementSummary
	if err := json.Unmarshal(summary, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted) != len(payload.Requirements) {
		t.Fatalf("persisted summary = %d requirements, want %d", len(persisted), len(payload.Requirements))
	}

	// Field allowlist: no observation value, no extra key.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	allowedTop := map[string]bool{
		"previousState": true, "previousDigest": true, "state": true, "digest": true,
		"releaseId": true, "requirementCount": true, "requirements": true,
		"truncated": true, "trigger": true,
	}
	for key := range doc {
		if !allowedTop[key] {
			t.Fatalf("unexpected payload key %q", key)
		}
	}
	items, _ := doc["requirements"].([]any)
	allowedReq := map[string]bool{
		"parameterId": true, "endpointId": true, "providerRef": true,
		"reason": true, "detail": true, "blocks": true,
	}
	for _, item := range items {
		row, _ := item.(map[string]any)
		for key := range row {
			if !allowedReq[key] {
				t.Fatalf("unexpected requirement key %q", key)
			}
		}
	}
	if strings.Contains(string(raw), "observation-value") {
		t.Fatalf("payload contains an observation value marker")
	}
}

func TestCollectionTransitionPayloadDetailCapIsRuneSafe(t *testing.T) {
	detail := strings.Repeat("è", 300)
	capped, cut := capCollectionDetail(detail)
	if !cut {
		t.Fatal("300-rune detail must be capped")
	}
	if len([]rune(capped)) != collectionPayloadDetailCap {
		t.Fatalf("capped detail = %d runes, want %d", len([]rune(capped)), collectionPayloadDetailCap)
	}
	if !strings.HasSuffix(capped, "...") {
		t.Fatalf("capped detail = %q, want an ellipsis suffix", capped)
	}
	short, cut := capCollectionDetail("probe-failed")
	if cut || short != "probe-failed" {
		t.Fatalf("short detail = %q (cut %v), want unchanged", short, cut)
	}
}

func TestCollectionTransitionPayloadRejectsEmptyDigest(t *testing.T) {
	_, _, err := buildCollectionTransitionPayload(store.CollectionSnapshot{}, supply.CollectionState{State: supply.CollectionCollecting}, "", "initial")
	if err == nil {
		t.Fatal("empty digest must fail closed")
	}
}

// S1: the first event has no previous state, so the payload omits previousState
// (the OpenAPI enum only describes real states) and keeps an empty
// previousDigest.
func TestCollectionTransitionPayloadFirstEventOmitsPreviousState(t *testing.T) {
	next := collectionStateFor(requirement("db.engine.version", "ep1", "ext.a@1", supply.CollectionReasonMissing, ""))
	raw, _, err := buildCollectionTransitionPayload(store.CollectionSnapshot{}, next, "", "initial")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["previousState"]; ok {
		t.Fatalf("first event must omit previousState: %v", doc)
	}
	if doc["previousDigest"] != "" {
		t.Fatalf("first event previousDigest = %v, want empty", doc["previousDigest"])
	}
}

// S3: the failure metric counts every occurrence while the log is limited to
// one line per host per window.
func TestCollectionTransitionErrorMetricAndLogGate(t *testing.T) {
	srv := &Server{Metrics: NewMetrics()}
	srv.noteCollectionTransitionError("h1", errors.New("boom"))
	srv.noteCollectionTransitionError("h1", errors.New("boom"))
	counters, _ := srv.Metrics.Snapshot()
	if got := counters[metricCollectionTransitionErrors]; got != 2 {
		t.Fatalf("error metric = %d, want 2", got)
	}
}

func TestCollectionTransitionLogGate(t *testing.T) {
	var gate collectionTransitionLog
	now := time.Now()
	if !gate.shouldLog("h1", now) {
		t.Fatal("the first failure must log")
	}
	if gate.shouldLog("h1", now.Add(30*time.Second)) {
		t.Fatal("a failure inside the window must be suppressed")
	}
	if !gate.shouldLog("h1", now.Add(61*time.Second)) {
		t.Fatal("a failure after the window must log")
	}
	if !gate.shouldLog("h2", now) {
		t.Fatal("the gate is per host")
	}
}

// The per-host log gate is bounded at fleet scale: it never grows past the cap.
func TestCollectionTransitionLogGateBound(t *testing.T) {
	var gate collectionTransitionLog
	now := time.Now()
	for i := 0; i < collectionTransitionLogHostsCap+100; i++ {
		gate.shouldLog(fmt.Sprintf("h%d", i), now)
	}
	if got := len(gate.last); got > collectionTransitionLogHostsCap {
		t.Fatalf("log gate map = %d hosts, want <= %d", got, collectionTransitionLogHostsCap)
	}
}
