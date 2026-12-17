package httpserver

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func TestReleaseCampaignAdmissionOrder(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	rel := store.OpenRelease{ReleaseID: "rel-1", EntryIDs: []string{"entry-a", "entry-b"}}
	baseFacts := hostReleaseFacts{predsOK: true, needsCampaign: true}
	activeOverride := &pacing.Override{
		Kind: pacing.OverridePacing, Reason: "maintenance window",
		ExpiresAt: timePtrTest(now.Add(time.Hour)),
	}
	expiredOverride := &pacing.Override{
		Kind: pacing.OverridePacing, Reason: "old", ExpiresAt: timePtrTest(now.Add(-time.Minute)),
	}

	cases := []struct {
		name        string
		facts       hostReleaseFacts
		canary      bool
		cap         bool
		in          *pacing.Input
		wantEntries int
		wantReason  string
		wantKind    string
	}{
		{
			name: "plain admission", facts: baseFacts, canary: true, cap: true,
			in:          &pacing.Input{Now: now, Policy: policy.ReleasePolicy{CanaryPercent: 100}},
			wantEntries: 2,
		},
		{
			name: "override wins canary and cap", facts: baseFacts, canary: false, cap: false,
			in:          &pacing.Input{Now: now, Policy: policy.ReleasePolicy{CanaryPercent: 1}, Override: activeOverride},
			wantEntries: 2, wantKind: pacing.OverridePacing,
		},
		{
			name: "expired override falls through to canary", facts: baseFacts, canary: false, cap: true,
			in:         &pacing.Input{Now: now, Policy: policy.ReleasePolicy{CanaryPercent: 1}, Override: expiredOverride},
			wantReason: "canary",
		},
		{
			name: "canary before pacing", facts: baseFacts, canary: false, cap: true,
			in: &pacing.Input{
				Now: now, StartsToday: 10,
				Policy: policy.ReleasePolicy{CanaryPercent: 1, MaxStartsPerDay: 1},
			},
			wantReason: "canary",
		},
		{
			name: "fleetCap before pacing", facts: baseFacts, canary: true, cap: false,
			in: &pacing.Input{
				Now: now, StartsToday: 10,
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxStartsPerDay: 1},
			},
			wantReason: "fleetCap",
		},
		{
			name: "day budget exhausted", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, StartsToday: 1,
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxStartsPerDay: 1},
			},
			wantReason: "pacing",
		},
		{
			name: "hour budget exhausted", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, StartsThisHour: 2,
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxStartsPerHour: 2},
			},
			wantReason: "pacing",
		},
		{
			name: "started mid-release is not re-paced", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, StartsToday: 1, Started: true,
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxStartsPerDay: 1},
			},
			wantEntries: 2,
		},
		{
			name: "backoff", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, Attempts: 1, NextEligibleAt: timePtrTest(now.Add(5 * time.Minute)),
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxAttempts: 5},
			},
			wantReason: "backoff",
		},
		{
			name: "retry exhaustion beats an expired backoff", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, Attempts: 5, NextEligibleAt: timePtrTest(now.Add(-time.Minute)),
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxAttempts: 5},
			},
			wantReason: "retry-exhausted",
		},
		{
			name: "retry backoff elapsed", facts: baseFacts, canary: true, cap: true,
			in: &pacing.Input{
				Now: now, Attempts: 2, NextEligibleAt: timePtrTest(now.Add(-time.Minute)),
				Policy: policy.ReleasePolicy{CanaryPercent: 100, MaxAttempts: 5},
			},
			wantEntries: 2,
		},
		{
			name:   "satisfied is never paced",
			facts:  hostReleaseFacts{predsOK: true, satisfied: true},
			canary: false, cap: false,
			in: &pacing.Input{
				Now: now, StartsToday: 99, Override: activeOverride,
				Policy: policy.ReleasePolicy{CanaryPercent: 1, MaxStartsPerDay: 1},
			},
		},
		{
			name:   "predicate miss needs no campaign",
			facts:  hostReleaseFacts{predsOK: false},
			canary: false, cap: false,
			in: &pacing.Input{
				Now: now, StartsToday: 99,
				Policy: policy.ReleasePolicy{MaxStartsPerDay: 1},
			},
		},
		{
			name: "kill switch keeps canary", facts: baseFacts, canary: false, cap: true,
			in:         nil,
			wantReason: "canary",
		},
		{
			name: "kill switch keeps fleetCap", facts: baseFacts, canary: true, cap: false,
			in:         nil,
			wantReason: "fleetCap",
		},
		{
			name: "kill switch ignores budgets", facts: baseFacts, canary: true, cap: true,
			in:          nil,
			wantEntries: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, reason, override := releaseCampaign(tc.facts, rel, tc.canary, tc.cap, tc.in)
			if len(entries) != tc.wantEntries {
				t.Fatalf("entries = %v, want %d", entries, tc.wantEntries)
			}
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
			gotKind := ""
			if override != nil {
				gotKind = override.Kind
			}
			if gotKind != tc.wantKind {
				t.Fatalf("override = %q, want %q", gotKind, tc.wantKind)
			}
		})
	}
}

func TestFleetPacingAdmissionFor(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	next := now.Add(15 * time.Minute)
	fp := &fleetPacing{
		Now: now,
		ByRelease: map[string]releasePacingState{
			"rel-1": {
				policy:         policy.ReleasePolicy{MaxStartsPerDay: 3, MaxAttempts: 4},
				startsToday:    2,
				startsThisHour: 1,
				started:        map[string]struct{}{"host-started": {}},
				retries: map[string]store.HostRetry{
					"host-retry": {HostID: "host-retry", ReleaseID: "rel-1", Attempts: 2, NextEligibleAt: &next},
				},
				overrides: map[string]store.HostOverride{
					"host-override": {HostID: "host-override", ReleaseID: "rel-1", Kind: pacing.OverrideBackoff},
				},
			},
		},
	}
	in := fp.admissionFor("rel-1", "host-retry")
	if in == nil || in.Attempts != 2 || in.NextEligibleAt == nil || !in.NextEligibleAt.Equal(next) {
		t.Fatalf("retry input = %+v", in)
	}
	if in.Policy.MaxStartsPerDay != 3 || in.StartsToday != 2 || in.StartsThisHour != 1 {
		t.Fatalf("counts/policy = %+v", in)
	}
	if !fp.admissionFor("rel-1", "host-started").Started {
		t.Fatal("started host not projected")
	}
	if ov := fp.admissionFor("rel-1", "host-override").Override; ov == nil || ov.Kind != pacing.OverrideBackoff {
		t.Fatalf("override = %+v", ov)
	}
	if fp.admissionFor("rel-2", "host-started") != nil {
		t.Fatal("unknown release must have no admission input")
	}
	var nilFleet *fleetPacing
	if nilFleet.admissionFor("rel-1", "host-started") != nil {
		t.Fatal("nil fleet pacing must have no admission input")
	}
	if nilFleet.activeOverride("rel-1", "host-override") != nil {
		t.Fatal("nil fleet pacing must expose no override")
	}
	if ov := fp.activeOverride("rel-1", "host-override"); ov == nil || ov.Kind != pacing.OverrideBackoff {
		t.Fatalf("active override = %+v", ov)
	}
}

func timePtrTest(t time.Time) *time.Time { return &t }
