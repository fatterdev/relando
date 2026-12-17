package store

import (
	"testing"
	"time"
)

func TestHostProjectionInputValidate(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	valid := HostProjectionInput{
		HostID: "h1", ReleaseID: "r1", State: "satisfied",
		Reason: "aligned", PlanDigest: "sha256:abc",
		Source: HostProjectionSourceDue, At: at,
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	for _, source := range []string{
		HostProjectionSourceDue, HostProjectionSourceReport, HostProjectionSourceBackfill,
	} {
		in := valid
		in.Source = source
		if err := in.validate(); err != nil {
			t.Fatalf("source %q rejected: %v", source, err)
		}
	}

	cases := []struct {
		name string
		in   HostProjectionInput
	}{
		{"missing host", func() HostProjectionInput { in := valid; in.HostID = ""; return in }()},
		{"missing state", func() HostProjectionInput { in := valid; in.State = ""; return in }()},
		{"zero time", func() HostProjectionInput { in := valid; in.At = time.Time{}; return in }()},
		{"unknown source", func() HostProjectionInput { in := valid; in.Source = "fleet"; return in }()},
		{"empty source", func() HostProjectionInput { in := valid; in.Source = ""; return in }()},
	}
	for _, tc := range cases {
		if err := tc.in.validate(); err == nil {
			t.Fatalf("%s: expected a validation error", tc.name)
		}
	}
}

func TestValidateReleaseFlow(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if err := validateReleaseFlow("r1", 14, now); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	for _, days := range []int{1, MaxReleaseFlowDays} {
		if err := validateReleaseFlow("r1", days, now); err != nil {
			t.Fatalf("days=%d rejected: %v", days, err)
		}
	}
	if err := validateReleaseFlow("", 14, now); err == nil {
		t.Fatal("empty release must be rejected")
	}
	if err := validateReleaseFlow("r1", 0, now); err == nil {
		t.Fatal("days=0 must be rejected")
	}
	if err := validateReleaseFlow("r1", MaxReleaseFlowDays+1, now); err == nil {
		t.Fatal("days above the cap must be rejected")
	}
	if err := validateReleaseFlow("r1", 14, time.Time{}); err == nil {
		t.Fatal("zero now must be rejected")
	}
}

// The reporting day is UTC v1: a local timestamp near midnight must bucket by
// its UTC instant, and the window is exactly `days` calendar days ending today.
func TestReleaseFlowWindowUTC(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	now := time.Date(2026, 11, 21, 0, 30, 0, 0, cet) // 2026-11-20T23:30Z
	from, to := releaseFlowWindow(now, 1)
	wantFrom := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	if !from.Equal(wantFrom) || !to.Equal(wantTo) {
		t.Fatalf("days=1 window = [%v,%v), want [%v,%v)", from, to, wantFrom, wantTo)
	}
	if from.Location() != time.UTC || to.Location() != time.UTC {
		t.Fatalf("window must be UTC, got %v..%v", from.Location(), to.Location())
	}

	from, to = releaseFlowWindow(now, 14)
	if got := to.Sub(from); got != 14*24*time.Hour {
		t.Fatalf("days=14 span = %v, want 336h", got)
	}
	if !to.Equal(wantTo) {
		t.Fatalf("days=14 to = %v, want %v", to, wantTo)
	}
	if !from.Equal(wantTo.AddDate(0, 0, -14)) {
		t.Fatalf("days=14 from = %v, want %v", from, wantTo.AddDate(0, 0, -14))
	}
}

func TestUTCDay(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	in := time.Date(2026, 11, 21, 0, 30, 0, 0, cet) // 2026-11-20T23:30Z
	got := utcDay(in)
	want := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	if !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("utcDay = %v (%v), want %v UTC", got, got.Location(), want)
	}
}

func TestIsRegression(t *testing.T) {
	cases := []struct {
		from, to string
		want     bool
	}{
		{"satisfied", "failed", true},
		{"satisfied", "missing", true},
		{"satisfied", "ineligible", true},
		{"satisfied", "satisfied", false},
		{"failed", "satisfied", false},
		{"missing", "failed", false},
		{"partial", "satisfied", false},
	}
	for _, tc := range cases {
		if got := isRegression(tc.from, tc.to); got != tc.want {
			t.Fatalf("isRegression(%q,%q) = %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestFillReleaseFlowDaysDenseChronological(t *testing.T) {
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	sets := map[string]*releaseFlowSets{
		"2026-11-02": {
			entered:   map[string]struct{}{"a": {}, "b": {}},
			satisfied: map[string]struct{}{"a": {}},
			failed:    map[string]struct{}{"c": {}},
			reentered: map[string]struct{}{"b": {}},
		},
	}
	got := fillReleaseFlowDays(from, 3, sets)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	wantDays := []time.Time{
		from,
		from.AddDate(0, 0, 1),
		from.AddDate(0, 0, 2),
	}
	for i, want := range wantDays {
		if !got[i].Day.Equal(want) || got[i].Day.Location() != time.UTC {
			t.Fatalf("day[%d] = %v (%v), want %v UTC", i, got[i].Day, got[i].Day.Location(), want)
		}
	}
	if got[0] != (ReleaseFlowDay{Day: wantDays[0]}) {
		t.Fatalf("empty day must be zero, got %+v", got[0])
	}
	if got[1].Entered != 2 || got[1].Satisfied != 1 || got[1].Failed != 1 || got[1].Reentered != 1 {
		t.Fatalf("day 2 = %+v", got[1])
	}
	if got[2] != (ReleaseFlowDay{Day: wantDays[2]}) {
		t.Fatalf("empty day must be zero, got %+v", got[2])
	}
}
