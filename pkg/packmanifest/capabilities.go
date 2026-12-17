package packmanifest

// Capability is a host capability a pack module may import (ADR-0010 §4).
// The broker provides every declared import; a call is allowed only when both
// the current entry and the host profile grant the capability.
type Capability string

const (
	CapFSRead        Capability = "fs_read"
	CapFSWriteScoped Capability = "fs_write_scoped"
	CapToolRun       Capability = "tool_run"
	CapResolveSecret Capability = "resolve_secret"
	CapEmitEvidence  Capability = "emit_evidence"
	CapStoreExec     Capability = "store_exec"
	CapStoreRead     Capability = "store_read"
	CapOSRead        Capability = "os_read"
	CapNetHTTP       Capability = "net_http"
	CapNetTCP        Capability = "net_tcp"
)

// RiskTier classifies the operational risk of a capability for Portal
// warnings and the security review gate.
type RiskTier string

const (
	RiskLow      RiskTier = "low"
	RiskMedium   RiskTier = "medium"
	RiskHigh     RiskTier = "high"
	RiskVeryHigh RiskTier = "very-high"
)

// knownCapabilityOrder is the stable capability surface v1 order.
var knownCapabilityOrder = []Capability{
	CapFSRead,
	CapFSWriteScoped,
	CapToolRun,
	CapResolveSecret,
	CapEmitEvidence,
	CapStoreExec,
	CapStoreRead,
	CapOSRead,
	CapNetHTTP,
	CapNetTCP,
}

var capabilityRisks = map[Capability]RiskTier{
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

// ParseCapability validates a capability name and returns its typed value.
func ParseCapability(name string) (Capability, bool) {
	c := Capability(name)
	if _, ok := capabilityRisks[c]; ok {
		return c, true
	}
	return "", false
}

// KnownCapabilities returns the capability surface v1 in stable order.
func KnownCapabilities() []Capability {
	return append([]Capability(nil), knownCapabilityOrder...)
}

// CapabilityRisk returns the risk tier for a capability. Unknown capabilities
// are treated as maximum risk (fail closed).
func CapabilityRisk(c Capability) RiskTier {
	if risk, ok := capabilityRisks[c]; ok {
		return risk
	}
	return RiskVeryHigh
}

// IsHighRisk reports whether a capability requires the documented security
// review before production enablement: tool_run, store_exec, net_http,
// net_tcp. Probe reads (store_read, os_read, fs_read) enable through per-pack
// grants under the operator's review (D13).
func IsHighRisk(c Capability) bool {
	switch CapabilityRisk(c) {
	case RiskHigh, RiskVeryHigh:
		return true
	default:
		return false
	}
}

// IsGuestCapability reports whether the capability is exposed to wasm guests.
// store_read and os_read are host-only: declarative probes run in the Agent and
// never receive a guest import (C3/D12).
func IsGuestCapability(c Capability) bool {
	return c != CapStoreRead && c != CapOSRead
}
