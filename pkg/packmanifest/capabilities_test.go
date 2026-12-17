package packmanifest

import "testing"

func TestKnownCapabilities(t *testing.T) {
	want := []Capability{
		CapFSRead, CapFSWriteScoped, CapToolRun, CapResolveSecret,
		CapEmitEvidence, CapStoreExec, CapStoreRead, CapOSRead, CapNetHTTP, CapNetTCP,
	}
	got := KnownCapabilities()
	if len(got) != len(want) {
		t.Fatalf("KnownCapabilities() length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("KnownCapabilities()[%d] = %q, want %q", i, got[i], want[i])
		}
		c, ok := ParseCapability(string(want[i]))
		if !ok || c != want[i] {
			t.Errorf("ParseCapability(%q) = (%q,%v), want (%q,true)", want[i], c, ok, want[i])
		}
	}
}

func TestParseCapabilityUnknown(t *testing.T) {
	for _, name := range []string{"", "fs_read_all", "net_udp", "bundle_read"} {
		if _, ok := ParseCapability(name); ok {
			t.Errorf("ParseCapability(%q) = true, want false", name)
		}
	}
}

func TestCapabilityRisk(t *testing.T) {
	want := map[Capability]RiskTier{
		CapFSRead:        RiskLow,
		CapFSWriteScoped: RiskMedium,
		CapToolRun:       RiskHigh,
		CapResolveSecret: RiskMedium,
		CapEmitEvidence:  RiskLow,
		CapStoreExec:     RiskHigh,
		CapStoreRead:     RiskMedium,
		CapOSRead:        RiskMedium,
		CapNetHTTP:       RiskHigh,
		CapNetTCP:        RiskVeryHigh,
	}
	for c, risk := range want {
		if got := CapabilityRisk(c); got != risk {
			t.Errorf("CapabilityRisk(%q) = %q, want %q", c, got, risk)
		}
	}
	if got := CapabilityRisk(Capability("unknown")); got != RiskVeryHigh {
		t.Errorf("CapabilityRisk(unknown) = %q, want %q", got, RiskVeryHigh)
	}
}

func TestIsHighRisk(t *testing.T) {
	high := []Capability{CapToolRun, CapStoreExec, CapNetHTTP, CapNetTCP}
	for _, c := range high {
		if !IsHighRisk(c) {
			t.Errorf("IsHighRisk(%q) = false, want true", c)
		}
	}
	for _, c := range []Capability{CapFSRead, CapFSWriteScoped, CapResolveSecret, CapEmitEvidence, CapStoreRead, CapOSRead} {
		if IsHighRisk(c) {
			t.Errorf("IsHighRisk(%q) = true, want false", c)
		}
	}
}

func TestHostOnlyCapabilities(t *testing.T) {
	for _, c := range []Capability{CapStoreRead, CapOSRead} {
		if IsGuestCapability(c) {
			t.Errorf("IsGuestCapability(%q) = true, want host-only", c)
		}
	}
	if !IsGuestCapability(CapFSRead) {
		t.Error("fs_read must remain a guest capability")
	}
	if IsHighRisk(CapOSRead) {
		t.Error("os_read must not be high-risk after the read-class retier")
	}
}
