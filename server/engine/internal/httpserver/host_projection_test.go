package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
)

// O3.2: the state age prefers the durable projection that describes the row,
// then the oldest active job, then the last report, and omits both fields when
// no source exists.
func TestFleetStateSince(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	projected := now.Add(-2 * time.Hour)
	jobAt := now.Add(-3 * time.Hour)
	lastSeen := now.Add(-4 * time.Hour)
	current := store.HostStateCurrent{
		HostID: "h1", ReleaseID: "r1", State: "satisfied", Since: projected,
	}

	check := func(name, gotSince string, gotAge *int64, want time.Time, wantOK bool) {
		t.Helper()
		if !wantOK {
			if gotSince != "" || gotAge != nil {
				t.Fatalf("%s: since=%q age=%v, want omitted", name, gotSince, gotAge)
			}
			return
		}
		if gotSince != want.UTC().Format(time.RFC3339) || gotAge == nil {
			t.Fatalf("%s: since=%q age=%v, want %v", name, gotSince, gotAge, want.UTC().Format(time.RFC3339))
		}
		wantAge := int64(now.Sub(want).Seconds())
		if *gotAge != wantAge {
			t.Fatalf("%s: age=%d, want %d", name, *gotAge, wantAge)
		}
	}

	gotSince, gotAge := fleetStateSince(current, true, "satisfied", "r1", jobAt, &lastSeen, now)
	check("projection", gotSince, gotAge, projected, true)

	gotSince, gotAge = fleetStateSince(current, true, "failed", "r1", jobAt, &lastSeen, now)
	check("state mismatch falls back to the job", gotSince, gotAge, jobAt, true)

	gotSince, gotAge = fleetStateSince(current, true, "satisfied", "r2", jobAt, &lastSeen, now)
	check("release mismatch falls back to the job", gotSince, gotAge, jobAt, true)

	gotSince, gotAge = fleetStateSince(store.HostStateCurrent{}, false, "satisfied", "r1", jobAt, &lastSeen, now)
	check("missing projection falls back to the job", gotSince, gotAge, jobAt, true)

	gotSince, gotAge = fleetStateSince(store.HostStateCurrent{}, false, "missing", "", time.Time{}, &lastSeen, now)
	check("last report fallback", gotSince, gotAge, lastSeen, true)

	gotSince, gotAge = fleetStateSince(store.HostStateCurrent{}, false, "missing", "", time.Time{}, nil, now)
	check("no source omits both fields", gotSince, gotAge, time.Time{}, false)

	future := store.HostStateCurrent{HostID: "h1", ReleaseID: "r1", State: "queued", Since: now.Add(time.Hour)}
	gotSince, gotAge = fleetStateSince(future, true, "queued", "r1", time.Time{}, nil, now)
	if gotAge == nil || *gotAge != 0 {
		t.Fatalf("future since age = %v, want 0", gotAge)
	}
	if gotSince != now.Add(time.Hour).Format(time.RFC3339) {
		t.Fatalf("future since = %q", gotSince)
	}
}

func TestFlowDaysFromQuery(t *testing.T) {
	cases := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{"", store.DefaultReleaseFlowDays, false},
		{"1", 1, false},
		{"14", 14, false},
		{"90", 90, false},
		{"0", 0, true},
		{"91", 0, true},
		{"-3", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/rm/v1/releases/r1/flow?days="+tc.raw, nil)
		got, err := flowDaysFromQuery(r)
		if (err != nil) != tc.wantErr {
			t.Fatalf("days=%q: err=%v wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("days=%q: got %d want %d", tc.raw, got, tc.want)
		}
	}
}

func TestHostTransitionLimitFromQuery(t *testing.T) {
	cases := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{"", store.DefaultHostTransitionLimit, false},
		{"1", 1, false},
		{"200", 200, false},
		{"999", 999, false}, // the store clamps to MaxHostTransitionLimit
		{"0", 0, true},
		{"-1", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/rm/v1/hosts/h1/transitions?limit="+tc.raw, nil)
		got, err := hostTransitionLimitFromQuery(r)
		if (err != nil) != tc.wantErr {
			t.Fatalf("limit=%q: err=%v wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("limit=%q: got %d want %d", tc.raw, got, tc.want)
		}
	}
}
