package supply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// PolicyVersion is the resolver policy version covered by the lock digest.
const PolicyVersion = "supply-v1"

// PlacementHost is the only placement implemented in v1 (D5).
const PlacementHost = "host"

// Reason codes (P9/P16).
const (
	ReasonNoProvider              = "no-provider"
	ReasonProviderUntrusted       = "provider-untrusted"
	ReasonProviderUnpinned        = "provider-unpinned"
	ReasonProviderIncompatible    = "provider-incompatible"
	ReasonProviderAmbiguous       = "provider-ambiguous"
	ReasonSchemaMismatch          = "schema-mismatch"
	ReasonExecutorContractMissing = "executor-contract-missing"
	ReasonExecutorRevMismatch     = "executor-rev-mismatch"
	ReasonEndpointMissing         = "endpoint-missing"
	ReasonEndpointAmbiguous       = "endpoint-ambiguous"
	ReasonCapabilityNotGranted    = "capability-not-granted"
	ReasonProbeStale              = "probe-stale"
	ReasonProbeError              = "probe-error"
	ReasonProbeRequired           = "probe-required"
	ReasonProbeUnknown            = "probe-unknown"
	ReasonProbeExpired            = "probe-expired"
	ReasonValueInvalid            = "value-invalid"
	ReasonLockMismatch            = "lock-mismatch"
	ReasonAgentProbeUnsupported   = "agent-probe-unsupported"
	ReasonAgentVocabularyUnknown  = "agent-vocabulary-unknown"
	ReasonUnsupportedPlacement    = "unsupported-placement"
	ReasonParameterMissing        = "parameter-missing"
)

// Admission reason codes (C5 M4). They are additive: a host resolved without
// an admission projection keeps the pre-M4 reason set above. The vocabulary
// codes are declared here and first used by the M7 vocabulary fence.
const (
	ReasonParameterNotAdmitted       = "parameter-not-admitted"
	ReasonParameterDeprecated        = "parameter-deprecated"
	ReasonParameterRetired           = "parameter-retired"
	ReasonProviderNotAdmitted        = "provider-not-admitted"
	ReasonProviderRevoked            = "provider-revoked"
	ReasonVocabularyUnavailable      = "vocabulary-unavailable"
	ReasonVocabularyContractMismatch = "vocabulary-contract-mismatch"
)

// IneligibleReason explains why a parameter/entry cannot be planned. It is
// surfaced in /due and Portal diagnosis (P16).
type IneligibleReason struct {
	Code        string `json:"code"`
	ParameterID string `json:"parameterId,omitempty"`
	EndpointID  string `json:"endpointId,omitempty"`
	EntryID     string `json:"entryId,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

func (r IneligibleReason) Error() string {
	subject := r.ParameterID
	if subject == "" {
		subject = r.EntryID
	}
	if subject == "" {
		return r.Code + ": " + r.Detail
	}
	if r.Detail == "" {
		return fmt.Sprintf("%s: %s", subject, r.Code)
	}
	return fmt.Sprintf("%s: %s: %s", subject, r.Code, r.Detail)
}

// ProbeRequest is one read-only probe request.
type ProbeRequest struct {
	ParameterID          string `json:"parameterId"`
	SchemaVersion        int    `json:"schemaVersion"`
	ProviderRef          string `json:"providerRef"`
	ProviderContentHash  string `json:"providerContentHash,omitempty"`
	ProviderSigningKeyID string `json:"providerSigningKeyId,omitempty"`
	EndpointID           string `json:"endpointId,omitempty"`
	Placement            string `json:"placement"`
	Deadline             string `json:"deadline,omitempty"`
	TTL                  string `json:"ttl,omitempty"`
	Priority             int    `json:"priority,omitempty"`
	Reason               string `json:"reason,omitempty"`
	// ContractDigest is paramcatalog.ContractDigest for the requested
	// contract. It is part of the probe-plan digest; an Agent that does not
	// know the contract refuses it (probeApi >= 3, C5 M6).
	ContractDigest string `json:"contractDigest,omitempty"`
}

// ProbePlan is the per-host probe request set.
type ProbePlan struct {
	SchemaVersion     int            `json:"schemaVersion"`
	VocabularyVersion string         `json:"vocabularyVersion"`
	LockDigest        string         `json:"lockDigest"`
	HostID            string         `json:"hostId"`
	Requests          []ProbeRequest `json:"requests"`
	Digest            string         `json:"digest"`
}

// Normalize sorts requests deterministically and computes the plan digest.
func (p *ProbePlan) Normalize() {
	if p == nil {
		return
	}
	sort.Slice(p.Requests, func(i, j int) bool {
		a, b := p.Requests[i], p.Requests[j]
		if a.ParameterID != b.ParameterID {
			return a.ParameterID < b.ParameterID
		}
		if a.EndpointID != b.EndpointID {
			return a.EndpointID < b.EndpointID
		}
		if a.ProviderRef != b.ProviderRef {
			return a.ProviderRef < b.ProviderRef
		}
		if a.SchemaVersion != b.SchemaVersion {
			return a.SchemaVersion < b.SchemaVersion
		}
		if a.ProviderContentHash != b.ProviderContentHash {
			return a.ProviderContentHash < b.ProviderContentHash
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		return a.Placement < b.Placement
	})
	p.Digest = p.ComputeDigest()
}

// ComputeDigest hashes the canonical plan without the digest field.
func (p ProbePlan) ComputeDigest() string {
	copyPlan := p
	copyPlan.Digest = ""
	copyPlan.Requests = append([]ProbeRequest(nil), p.Requests...)
	for i := range copyPlan.Requests {
		// The deadline is a wall-clock hint, not part of the deterministic
		// request contract; excluding it keeps repeated plans identical (A6).
		copyPlan.Requests[i].Deadline = ""
	}
	sort.Slice(copyPlan.Requests, func(i, j int) bool {
		a, b := copyPlan.Requests[i], copyPlan.Requests[j]
		if a.ParameterID != b.ParameterID {
			return a.ParameterID < b.ParameterID
		}
		if a.EndpointID != b.EndpointID {
			return a.EndpointID < b.EndpointID
		}
		if a.ProviderRef != b.ProviderRef {
			return a.ProviderRef < b.ProviderRef
		}
		if a.SchemaVersion != b.SchemaVersion {
			return a.SchemaVersion < b.SchemaVersion
		}
		if a.ProviderContentHash != b.ProviderContentHash {
			return a.ProviderContentHash < b.ProviderContentHash
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		return a.Placement < b.Placement
	})
	return digest("relando-probe-plan-v1", copyPlan)
}

// LockParameter is the parameter contract captured in a release lock.
type LockParameter struct {
	ID            string   `json:"id"`
	SchemaVersion int      `json:"schemaVersion"`
	Scope         string   `json:"scope"`
	EndpointKinds []string `json:"endpointKinds,omitempty"`
	Freshness     string   `json:"freshness,omitempty"`
	// ContractDigest is paramcatalog.ContractDigest for this contract. A
	// persisted pre-M4 lock has no such field, deserializes with "" and keeps
	// its digest (C5 A9); new locks carry it and the lock digest covers it.
	ContractDigest string `json:"contractDigest,omitempty"`
}

// LockProvider is the admitted provider captured in a release lock.
type LockProvider struct {
	ParameterID   string   `json:"parameterId"`
	ProviderRef   string   `json:"providerRef"`
	ContentHash   string   `json:"contentHash,omitempty"`
	SigningKeyID  string   `json:"signingKeyId,omitempty"`
	Trust         string   `json:"trust,omitempty"`
	EndpointKinds []string `json:"endpointKinds,omitempty"`
}

// LockExecutor is the executor contract captured in a release lock.
type LockExecutor struct {
	ID          string          `json:"id"`
	Rev         int             `json:"rev"`
	ContentHash string          `json:"contentHash,omitempty"`
	Requires    []LockParameter `json:"requires,omitempty"`
	Produces    []LockParameter `json:"produces,omitempty"`
}

// ReleaseSupplyLock is the release base of the effective lock (D8).
type ReleaseSupplyLock struct {
	ReleaseID     string          `json:"releaseId"`
	PolicyVersion string          `json:"policyVersion"`
	Parameters    []LockParameter `json:"parameters"`
	Providers     []LockProvider  `json:"providers"`
	Executors     []LockExecutor  `json:"executors"`
	Digest        string          `json:"digest"`
}

// Normalize sorts the lock and computes its digest.
func (l *ReleaseSupplyLock) Normalize() {
	if l == nil {
		return
	}
	if l.PolicyVersion == "" {
		l.PolicyVersion = PolicyVersion
	}
	sort.Slice(l.Parameters, func(i, j int) bool { return l.Parameters[i].ID < l.Parameters[j].ID })
	sort.Slice(l.Providers, func(i, j int) bool {
		if l.Providers[i].ParameterID != l.Providers[j].ParameterID {
			return l.Providers[i].ParameterID < l.Providers[j].ParameterID
		}
		if l.Providers[i].ProviderRef != l.Providers[j].ProviderRef {
			return l.Providers[i].ProviderRef < l.Providers[j].ProviderRef
		}
		if l.Providers[i].ContentHash != l.Providers[j].ContentHash {
			return l.Providers[i].ContentHash < l.Providers[j].ContentHash
		}
		return l.Providers[i].SigningKeyID < l.Providers[j].SigningKeyID
	})
	sort.Slice(l.Executors, func(i, j int) bool {
		if l.Executors[i].ID != l.Executors[j].ID {
			return l.Executors[i].ID < l.Executors[j].ID
		}
		return l.Executors[i].Rev < l.Executors[j].Rev
	})
	l.Digest = l.ComputeDigest()
}

// ComputeDigest hashes the canonical release lock without the digest field.
func (l ReleaseSupplyLock) ComputeDigest() string {
	copyLock := l
	copyLock.Digest = ""
	return digest("relando-release-supply-lock-v1", copyLock)
}

// HostEndpointBinding is the host-side endpoint identity.
type HostEndpointBinding struct {
	EndpointID string `json:"endpointId"`
	Kind       string `json:"kind"`
	Scope      string `json:"scope,omitempty"`
}

// ParameterBinding binds one parameter to an endpoint/provider on a host.
type ParameterBinding struct {
	ParameterID string `json:"parameterId"`
	EndpointID  string `json:"endpointId,omitempty"`
	ProviderRef string `json:"providerRef"`
}

// HostSupplyBinding is the host side of the effective lock (D8).
type HostSupplyBinding struct {
	HostID    string                `json:"hostId"`
	Endpoints []HostEndpointBinding `json:"endpoints"`
	Bindings  []ParameterBinding    `json:"bindings"`
	Digest    string                `json:"digest"`
}

// Normalize sorts the binding and computes its digest.
func (b *HostSupplyBinding) Normalize() {
	if b == nil {
		return
	}
	sort.Slice(b.Endpoints, func(i, j int) bool {
		if b.Endpoints[i].EndpointID != b.Endpoints[j].EndpointID {
			return b.Endpoints[i].EndpointID < b.Endpoints[j].EndpointID
		}
		return b.Endpoints[i].Kind < b.Endpoints[j].Kind
	})
	sort.Slice(b.Bindings, func(i, j int) bool {
		if b.Bindings[i].ParameterID != b.Bindings[j].ParameterID {
			return b.Bindings[i].ParameterID < b.Bindings[j].ParameterID
		}
		if b.Bindings[i].EndpointID != b.Bindings[j].EndpointID {
			return b.Bindings[i].EndpointID < b.Bindings[j].EndpointID
		}
		return b.Bindings[i].ProviderRef < b.Bindings[j].ProviderRef
	})
	b.Digest = b.ComputeDigest()
}

// ComputeDigest hashes the canonical host binding without the digest field.
func (b HostSupplyBinding) ComputeDigest() string {
	copyBinding := b
	copyBinding.Digest = ""
	return digest("relando-host-supply-binding-v1", copyBinding)
}

// EffectiveLockDigest composes the release and host digests (D8).
func EffectiveLockDigest(releaseDigest, hostDigest string) string {
	sum := sha256.Sum256([]byte("relando-supply-lock-v1\n" + releaseDigest + "\n" + hostDigest))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CanonicalJSON returns compact JSON. Go marshals map keys in sorted order and
// struct fields in declaration order; slices are sorted by Normalize.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func digest(prefix string, v any) string {
	raw, err := CanonicalJSON(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(prefix+"\n"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseDeadline parses a request deadline; empty means no deadline.
func ParseDeadline(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}
