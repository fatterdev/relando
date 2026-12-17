// Package supply defines the probe/executor supply-chain contracts shared by
// the Engine and the Agent: observations, ProbePlan, SupplyChainLock and their
// canonical digests (D6/D8/D10). It is deliberately transport-free.
package supply

import (
	"fmt"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// Reported observation statuses. Stale/missing are Engine-computed states, not
// Agent-reported ones.
const (
	StatusOK      = "ok"
	StatusError   = "error"
	StatusUnknown = "unknown"
)

// Effective statuses.
const (
	EffectiveOK      = "ok"
	EffectiveStale   = "stale"
	EffectiveError   = "error"
	EffectiveUnknown = "unknown"
	EffectiveMissing = "missing"
)

// Probe API versions. An Engine-first rollout fails closed: an older Agent is
// fenced instead of mismatching or executing a contract it cannot resolve.
const (
	// ProbeAPICollection is the first version that understands the collection
	// phase (D11): /due collection entries must be mirrored so P13 plan parity
	// holds. Pre-v2 Agents are fenced as agent-probe-unsupported.
	ProbeAPICollection = 2
	// ProbeAPIVocabulary is the first version with per-parameter vocabulary
	// knowledge (C5 M6): the Agent reports knownParameters and verifies each
	// probe request's contractDigest, so the Engine fences only the parameters
	// the Agent does not know.
	ProbeAPIVocabulary = 3
	// ProbeAPI is the current Agent probe runtime API version.
	ProbeAPI = ProbeAPIVocabulary
)

// SupportedProbeAPI reports whether the Engine accepts an observation report
// from this probe runtime version. A newer Agent against an older Engine is
// rejected (fail closed); the Engine release ships before the Agent wave.
func SupportedProbeAPI(version int) bool {
	return version >= ProbeAPICollection && version <= ProbeAPI
}

// Endpoint is the host-reported endpoint identity. Addresses, DSNs and
// credentials never enter this type.
type Endpoint struct {
	EndpointID string `json:"endpointId"`
	Kind       string `json:"kind"`
	Scope      string `json:"scope,omitempty"`
}

// Observation is one parameter observation with provenance.
type Observation struct {
	HostID              string    `json:"hostId,omitempty"`
	EndpointID          string    `json:"endpointId,omitempty"`
	ParameterID         string    `json:"parameterId"`
	SchemaVersion       int       `json:"schemaVersion"`
	Value               any       `json:"value,omitempty"`
	ObservedAt          time.Time `json:"observedAt"`
	Status              string    `json:"status"`
	ProviderRef         string    `json:"providerRef,omitempty"`
	ProviderVersion     string    `json:"providerVersion,omitempty"`
	ProviderContentHash string    `json:"providerContentHash,omitempty"`
	SigningKeyID        string    `json:"signingKeyId,omitempty"`
	EvidenceRef         string    `json:"evidenceRef,omitempty"`
	ErrorCode           string    `json:"errorCode,omitempty"`
	ErrorDetail         string    `json:"errorDetail,omitempty"`
}

// ObservationError is a probe-level failure that did not produce a value.
type ObservationError struct {
	ParameterID string `json:"parameterId"`
	EndpointID  string `json:"endpointId,omitempty"`
	Code        string `json:"code"`
	Detail      string `json:"detail,omitempty"`
}

// ObservationReport is the machine-authenticated POST /observations body.
type ObservationReport struct {
	HostID            string             `json:"hostId"`
	LockDigest        string             `json:"lockDigest,omitempty"`
	ProbeAPI          int                `json:"probeApi,omitempty"`
	VocabularyVersion string             `json:"vocabularyVersion,omitempty"`
	Observations      []Observation      `json:"observations"`
	Errors            []ObservationError `json:"errors,omitempty"`
}

// ObservationRejection is one rejected item in an ObservationReportResponse.
type ObservationRejection struct {
	ParameterID string `json:"parameterId,omitempty"`
	EndpointID  string `json:"endpointId,omitempty"`
	Code        string `json:"code"`
	Detail      string `json:"detail,omitempty"`
}

// ObservationReportResponse is the Engine's accepted/rejected summary.
type ObservationReportResponse struct {
	Accepted int                    `json:"accepted"`
	Rejected []ObservationRejection `json:"rejected"`
}

// EffectiveStatus computes the Engine-side status from an observation and the
// parameter's freshness. A nil observation is missing.
func EffectiveStatus(obs *Observation, freshness time.Duration, now time.Time) (string, string) {
	if obs == nil {
		return EffectiveMissing, "no observation"
	}
	switch obs.Status {
	case StatusError:
		reason := obs.ErrorCode
		if reason == "" {
			reason = "probe error"
		}
		if strings.TrimSpace(obs.ErrorDetail) != "" {
			reason += ": " + CollectionDetail(obs.ErrorDetail)
		}
		return EffectiveError, reason
	case StatusUnknown:
		return EffectiveUnknown, "probe returned unknown"
	case StatusOK:
	default:
		return EffectiveUnknown, fmt.Sprintf("unknown observation status %q", obs.Status)
	}
	if obs.ObservedAt.IsZero() {
		return EffectiveUnknown, "observation has no timestamp"
	}
	if freshness > 0 && !now.Before(obs.ObservedAt.Add(freshness)) {
		return EffectiveStale, fmt.Sprintf("observed %s ago, freshness %s", now.Sub(obs.ObservedAt).Round(time.Second), freshness)
	}
	return EffectiveOK, ""
}

// ValidateValue delegates to the catalog validator. It remains for callers
// that still import supply; the catalog package is the single source of the
// value rules.
func ValidateValue(p paramcatalog.Parameter, value any) error {
	return paramcatalog.ValidateValue(p, value)
}

// ProviderIdentity is the selected provider for one observation key.
// Alternatives carries the other admitted providers when selection is
// ambiguous; the filter accepts any of them, while the resolver still fails
// closed (or uses the release lock) for execution.
type ProviderIdentity struct {
	ProviderRef  string
	ContentHash  string
	SigningKeyID string
	Alternatives []ProviderIdentity
}

// Matches reports whether an observation carries an admitted provider's
// provenance. Empty fields are not compared (legacy observations).
func (p ProviderIdentity) Matches(obs Observation) bool {
	if p.matchesOne(obs) {
		return true
	}
	for _, alternative := range p.Alternatives {
		if alternative.matchesOne(obs) {
			return true
		}
	}
	return false
}

func (p ProviderIdentity) matchesOne(obs Observation) bool {
	if p.ProviderRef != "" && obs.ProviderRef != "" && obs.ProviderRef != p.ProviderRef {
		return false
	}
	if p.ContentHash != "" && obs.ProviderContentHash != "" && !strings.EqualFold(p.ContentHash, obs.ProviderContentHash) {
		return false
	}
	if p.SigningKeyID != "" && obs.SigningKeyID != "" && !strings.EqualFold(p.SigningKeyID, obs.SigningKeyID) {
		return false
	}
	return true
}

// ObservationKey names one parameter/endpoint observation slot.
func ObservationKey(parameterID, endpointID string) string {
	return parameterID + "\x00" + endpointID
}

// ApplyObservations overlays fresh catalogued observations on dimensions. It
// clears canonical observed dims first (so a stale/error/missing observation
// cannot leave a stale seed in place), then sets only fresh `ok` values. The
// legacy dbEngineVersion alias is mirrored only from a fresh observation.
// Endpoint-scoped parameters require exactly one matching host endpoint; an
// observation for a different endpoint is ignored.
func ApplyObservations(dims map[string]any, observations []Observation, catalog *paramcatalog.Catalog, endpoints []Endpoint, now time.Time) {
	ApplyObservationsFiltered(dims, observations, catalog, endpoints, now, nil)
}

// ApplyObservationsFiltered is ApplyObservations with a provider filter. A
// non-nil allowed map accepts only observations whose provenance matches the
// selected provider for that parameter/endpoint; observations for parameters
// absent from the map are ignored (fail closed). This closes the predicate-only
// observation pinning gap (D11): a foreign enabled provider cannot satisfy a
// condition that the collection projection resolved to another provider.
func ApplyObservationsFiltered(dims map[string]any, observations []Observation, catalog *paramcatalog.Catalog, endpoints []Endpoint, now time.Time, allowed map[string]ProviderIdentity) {
	if dims == nil || catalog == nil {
		return
	}
	for _, p := range catalog.Parameters {
		if p.Kind == paramcatalog.KindObserved {
			delete(dims, p.ID)
		}
	}
	bound := map[string]Endpoint{}
	for _, p := range catalog.Parameters {
		if p.Scope != paramcatalog.ScopeEndpoint {
			continue
		}
		var matches []Endpoint
		for _, endpoint := range endpoints {
			if len(p.EndpointKinds) == 0 || contains(p.EndpointKinds, endpoint.Kind) {
				matches = append(matches, endpoint)
			}
		}
		if len(matches) == 1 {
			bound[p.ID] = matches[0]
		}
	}
	for _, obs := range observations {
		p, ok := catalog.Lookup(obs.ParameterID)
		if !ok || p.Kind != paramcatalog.KindObserved {
			continue
		}
		if allowed != nil {
			identity, ok := allowed[ObservationKey(obs.ParameterID, obs.EndpointID)]
			if !ok || !identity.Matches(obs) {
				continue
			}
		}
		if p.Scope == paramcatalog.ScopeEndpoint {
			endpoint, ok := bound[p.ID]
			if !ok || obs.EndpointID != endpoint.EndpointID {
				continue
			}
		} else if obs.EndpointID != "" {
			continue
		}
		freshness, _ := p.FreshnessDuration()
		status, _ := EffectiveStatus(&obs, freshness, now)
		if status != EffectiveOK {
			continue
		}
		dims[p.ID] = obs.Value
		if p.ID == "db.engine.version" {
			dims["dbEngineVersion"] = obs.Value
		}
	}
}
