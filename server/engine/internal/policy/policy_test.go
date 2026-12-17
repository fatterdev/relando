package policy_test

import (
	"encoding/json"
	"testing"

	"github.com/fatterdev/relando/server/engine/internal/policy"
)

func TestHostInCanaryStableAndMonotonic(t *testing.T) {
	a := policy.HostInCanary("rel-1", "host-a", 50)
	b := policy.HostInCanary("rel-1", "host-a", 50)
	if a != b {
		t.Fatal("canary membership must be stable")
	}
	if !policy.HostInCanary("rel-1", "any", 100) {
		t.Fatal("100% includes all")
	}
	if policy.HostInCanary("rel-1", "any", 0) {
		t.Fatal("0% includes none")
	}
}

func TestFilterCampaignForHost(t *testing.T) {
	p := policy.ReleasePolicy{CanaryPercent: 100}
	got := policy.FilterCampaignForHost("r", "h", p, []string{"e1"})
	if len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	p.CanaryPercent = 1
	_ = policy.FilterCampaignForHost("r", "h-unlikely", p, []string{"e1"})
}

func TestOrderHostsAndApplyFleetCapMonotonic(t *testing.T) {
	hosts := []string{"host-a", "host-b", "host-c", "host-d"}
	ordered := policy.OrderHostsForRelease("rel-wave-1", hosts)
	wave2 := policy.ApplyFleetCap(ordered, 2)
	wave3 := policy.ApplyFleetCap(ordered, 3)
	if len(wave2) != 2 || len(wave3) != 3 {
		t.Fatalf("unexpected cap sizes: %d, %d", len(wave2), len(wave3))
	}
	// Raising fleetCap from 2 to 3 must keep every host already admitted in wave2.
	for h := range wave2 {
		if _, ok := wave3[h]; !ok {
			t.Fatalf("raising fleetCap evicted host %s from wave", h)
		}
	}
	all := policy.ApplyFleetCap(ordered, 0)
	if len(all) != 4 {
		t.Fatalf("unlimited: %v", all)
	}
}

func TestParseAndValidateReleasePolicy(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"canaryPercent": 25, "fleetCap": 10})
	p, err := policy.ParseReleasePolicy(raw)
	if err != nil || p.CanaryPercent != 25 || p.FleetCap != 10 {
		t.Fatalf("got %+v err=%v", p, err)
	}
	// canaryPercent: 0 must fail validation instead of silently rolling out to 100%!
	badZero, _ := json.Marshal(map[string]any{"canaryPercent": 0})
	if _, err := policy.ValidateReleasePolicy(badZero); err == nil {
		t.Fatal("expected canaryPercent=0 to fail validation")
	}
	badOver, _ := json.Marshal(map[string]any{"canaryPercent": 105})
	if _, err := policy.ValidateReleasePolicy(badOver); err == nil {
		t.Fatal("expected canaryPercent=105 to fail validation")
	}
	badCap, _ := json.Marshal(map[string]any{"fleetCap": -1})
	if _, err := policy.ValidateReleasePolicy(badCap); err == nil {
		t.Fatal("expected negative fleetCap to fail validation")
	}
}
