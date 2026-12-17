package httpserver

import (
	"encoding/json"
	"testing"
)

// TestSelectReleaseIndex pins the deterministic per-host release queue: the
// oldest predicate-true release the host is not satisfied for, else the oldest
// predicate-true release, else the oldest open release.
func TestSelectReleaseIndex(t *testing.T) {
	ok := func(needs, satisfied bool) hostReleaseFacts {
		return hostReleaseFacts{predsOK: true, needsCampaign: needs, satisfied: satisfied}
	}
	failing := hostReleaseFacts{predsOK: false, predReason: "release requirement predicate not satisfied"}

	cases := []struct {
		name  string
		facts []hostReleaseFacts
		want  int
	}{
		{"no release", nil, -1},
		{"oldest unfinished wins", []hostReleaseFacts{ok(true, false), ok(true, false)}, 0},
		{"skip predicate-failing releases", []hostReleaseFacts{failing, ok(true, false)}, 1},
		{"skip satisfied older releases", []hostReleaseFacts{ok(false, true), ok(true, false)}, 1},
		{"all satisfied: oldest predicate-true", []hostReleaseFacts{ok(false, true), ok(false, true)}, 0},
		{"none predicate-true: oldest open", []hostReleaseFacts{failing, failing}, 0},
		{"blocked is unfinished, never skipped", []hostReleaseFacts{failing, ok(false, false), ok(true, false)}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectReleaseIndex(tc.facts); got != tc.want {
				t.Fatalf("selectReleaseIndex = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestDimsHashStableAndSensitive pins the hint fingerprint: identical dims hash
// identically (so a steady host keeps its snapshot selection) and any dim change
// invalidates the hint (so a report always re-walks the release list).
func TestDimsHashStableAndSensitive(t *testing.T) {
	a := dimsFromStateWithApplied(json.RawMessage(`{"dimensions":{"sql.shared":52,"agent":"8.73"}}`), nil, nil)
	b := dimsFromStateWithApplied(json.RawMessage(`{"dimensions":{"agent":"8.73","sql.shared":52}}`), nil, nil)
	if dimsHash(a) == "" {
		t.Fatal("dims hash is empty")
	}
	if dimsHash(a) != dimsHash(b) {
		t.Fatalf("equal dims hashed differently: %q vs %q", dimsHash(a), dimsHash(b))
	}
	c := dimsFromStateWithApplied(json.RawMessage(`{"dimensions":{"sql.shared":51,"agent":"8.73"}}`), nil, nil)
	if dimsHash(a) == dimsHash(c) {
		t.Fatal("a dim change did not change the hint fingerprint")
	}
}
